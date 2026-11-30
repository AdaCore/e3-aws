"""Provide CloudFormation stack and template management."""

from __future__ import annotations

import logging
import re
import time
import uuid
from datetime import datetime

try:
    from datetime import UTC
except ImportError:
    # Python < 3.11 does not have datetime.UTC
    from datetime import timezone

    UTC = timezone.utc

from enum import Enum

import botocore.exceptions
import yaml
from typing_extensions import override

from e3.aws import Iterate
from e3.env import Env

from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator, Mapping

    from types_boto3_cloudformation import CloudFormationClient
    from types_boto3_cloudformation.literals import ResourceStatusType
    from types_boto3_cloudformation.type_defs import (
        CreateChangeSetInputTypeDef,
        CreateChangeSetOutputTypeDef,
        CreateStackInputTypeDef,
        DescribeChangeSetOutputTypeDef,
        EstimateTemplateCostOutputTypeDef,
        StackEventTypeDef,  # noqa: F401 Used in double quotes
        StackTypeDef,
        ValidateTemplateOutputTypeDef,
    )

    from typing import Any, ParamSpec, Self, TypeVar

    P = ParamSpec("P")
    T = TypeVar("T")


logger = logging.getLogger(__name__)

VALID_STACK_NAME = re.compile("^[a-zA-Z][a-zA-Z0-9-]*$")
VALID_STACK_NAME_MAX_LEN = 128

# Transient CloudFormation stack statuses that indicate an operation is still
# in flight and warrant polling. All other statuses (including the stable
# REVIEW_IN_PROGRESS) are treated as terminal for the purpose of wait().
_TRANSIENT_STACK_STATUSES: frozenset[str] = frozenset(
    [
        "CREATE_IN_PROGRESS",
        "DELETE_IN_PROGRESS",
        "IMPORT_IN_PROGRESS",
        "IMPORT_ROLLBACK_IN_PROGRESS",
        "ROLLBACK_IN_PROGRESS",
        "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
        "UPDATE_IN_PROGRESS",
        "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS",
        "UPDATE_ROLLBACK_IN_PROGRESS",
    ]
)

# Transient CloudFormation *resource* statuses for use in resource_status().
# Derived from ResourceStatusType literals; distinct from stack statuses because
# resources expose EXPORT_* statuses that stacks do not, and lack the
# CLEANUP_IN_PROGRESS and REVIEW_IN_PROGRESS variants.
_TRANSIENT_RESOURCE_STATUSES: frozenset[str] = frozenset(
    [
        "CREATE_IN_PROGRESS",
        "DELETE_IN_PROGRESS",
        "EXPORT_IN_PROGRESS",
        "EXPORT_ROLLBACK_IN_PROGRESS",
        "IMPORT_IN_PROGRESS",
        "IMPORT_ROLLBACK_IN_PROGRESS",
        "ROLLBACK_IN_PROGRESS",
        "UPDATE_IN_PROGRESS",
        "UPDATE_ROLLBACK_IN_PROGRESS",
    ]
)


def client(name: str) -> Callable:
    """Decorate a function to handle automatically AWS client retrieval.

    The function in input should take a mandatory argument called client.
    The function seen by the user will have an optional argument region
    to select the region in which the client is created.

    :param name: client name
    :type name: str
    """

    def decorator(func: Callable[P, T]) -> Callable[P, T]:
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
            aws_env = Env().aws_env
            if "region" in kwargs:
                region = kwargs["region"]
                del kwargs["region"]
            else:
                region = aws_env.default_region
            client = aws_env.client(name, region=region)
            kwargs["client"] = client
            return func(*args, **kwargs)

        return wrapper

    return decorator


@client("cloudformation")
def get_stack_template(stack_name: str, /, client: CloudFormationClient) -> str | None:
    """Get the template of a stack.

    :param stack_name: the name or the unique stack ID that's associated with
        the stack
    :param client: AWS client
    :return: the template, or None if the stack doesn't exist
    """
    try:
        return cast("str", client.get_template(StackName=stack_name)["TemplateBody"])
    except botocore.exceptions.ClientError as e:
        if e.response["Error"]["Code"] == "ValidationError":
            return None

        raise


class AWSType(Enum):
    """Cloud Formation resource types."""

    IAM_GROUP = "AWS::IAM::Group"
    IAM_ROLE = "AWS::IAM::Role"
    IAM_USER = "AWS::IAM::User"
    IAM_POLICY = "AWS::IAM::Policy"
    IAM_INSTANCE_PROFILE = "AWS::IAM::InstanceProfile"
    S3_BUCKET = "AWS::S3::Bucket"
    S3_BUCKET_POLICY = "AWS::S3::BucketPolicy"
    CODE_COMMIT_REPOSITORY = "AWS::CodeCommit::Repository"


class GetAtt:
    """Intrinsic function Fn::Getatt."""

    def __init__(self, name: str, attribute: str) -> None:
        """Initialize a Getatt instance.

        :param name: resource name
        :param attribute: attribute name
        """
        self.name = name
        self.attribute = attribute


class Ref:
    """Intrinsic function Fn::Ref."""

    def __init__(self, name: str) -> None:
        """Initialize a reference.

        :param name: resource name
        """
        self.name = name


class Base64:
    """Intrinsic function Fn::Base64."""

    def __init__(self, content: str | Sub) -> None:
        """Initialize a base64 content.

        :param content: content to be encoded into base64
        """
        self.content = content


class Join:
    """Intrinsic function Fn::Join."""

    def __init__(self, content: list[Any], delimiter: str = "") -> None:
        """Initialize a Join object.

        :param content: a list
        :param delimiter: a join delimiter
        """
        self.content = content
        self.delimiter = delimiter


class Sub:
    """Intrinsic function Fn::Sub."""

    def __init__(self, content: str, variables: dict[str, str] | None = None) -> None:
        """Initialize a Sub object.

        :param content: a string
        :param variables: a dict asssociating a key to a value
        """
        self.content = content
        self.variables = dict(variables) if variables else None


# Declare Yaml representer for intrinsic functions


def getatt_representer(dumper: CFNYamlDumper, data: GetAtt) -> yaml.ScalarNode:
    """Represent a GetAtt intrinsic function in YAML.

    :param dumper: the YAML dumper instance
    :param data: the GetAtt data to serialize
    :return: a YAML scalar node with the !GetAtt tag
    """
    return dumper.represent_scalar("!GetAtt", f"{data.name}.{data.attribute}")


def ref_representer(dumper: CFNYamlDumper, data: Ref) -> yaml.ScalarNode:
    """Represent a Ref intrinsic function in YAML.

    :param dumper: the YAML dumper instance
    :param data: the Ref data to serialize
    :return: a YAML scalar node with the !Ref tag
    """
    return dumper.represent_scalar("!Ref", data.name)


def base64_representer(dumper: CFNYamlDumper, data: Base64) -> yaml.MappingNode:
    """Represent a Base64 intrinsic function in YAML.

    :param dumper: the YAML dumper instance
    :param data: the Base64 data to serialize
    :return: a YAML mapping node with the Fn::Base64 key
    """
    return dumper.represent_dict({"Fn::Base64": data.content})


def sub_representer(
    dumper: CFNYamlDumper, data: Sub
) -> yaml.SequenceNode | yaml.ScalarNode:
    """Represent a Sub intrinsic function in YAML.

    :param dumper: the YAML dumper instance
    :param data: the Sub data to serialize
    :return: a YAML node with the !Sub tag
    """
    if data.variables:
        return dumper.represent_sequence("!Sub", [data.content, data.variables])
    return dumper.represent_scalar("!Sub", data.content)


def join_representer(dumper: CFNYamlDumper, data: Join) -> yaml.SequenceNode:
    """Represent a Join intrinsic function in YAML.

    :param dumper: the YAML dumper instance
    :param data: the Join data to serialize
    :return: a YAML sequence node with the !Join tag
    """
    return dumper.represent_sequence("!Join", [data.delimiter, data.content])


class CFNYamlDumper(yaml.Dumper):
    """Provide a YAML dumper for CloudFormation templates."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:  # noqa: ANN401
        """Yaml dumper for cloud formation templates.

        See yaml.Dumper documentation.
        """
        super().__init__(*args, **kwargs)

        self.add_representer(GetAtt, getatt_representer)
        self.add_representer(Ref, ref_representer)
        self.add_representer(Base64, base64_representer)
        self.add_representer(Join, join_representer)
        self.add_representer(Sub, sub_representer)

    @override
    def ignore_aliases(self, data: object) -> bool:
        """Ignore aliases."""
        return True


class Resource:
    """A CloudFormation resource."""

    # List of valid attribute names
    ATTRIBUTES: Iterable[str] = ()

    def __init__(self, name: str, kind: AWSType) -> None:
        """Initialize a resource.

        :param name: name of the resource (alphanumeric)
        :param kind: resource kind
        """
        assert isinstance(kind, AWSType), (
            f"resource kind should be an AWSType: found {kind}"
        )
        assert name.isalnum(), f"resource name should be alphanumeric: found {name}"
        self.name = name
        self.kind = kind
        self.depends: str | None = None

        # Track region in which the resource is created
        e = Env()
        if hasattr(e, "aws_env"):
            self.region = Env().aws_env.default_region
        else:
            self.region = "invalid-region"
        self.metadata: dict = {}

    def getatt(self, name: str) -> GetAtt:
        """Return an attribute reference.

        :param name: attribute name. should one of the valid attribute
            declared in ATTRIBUTES class variable
        :return: a getatt object

        """
        assert name in self.ATTRIBUTES, f"invalid attribute {name}"
        return GetAtt(self.name, name)

    @property
    def ref(self) -> Ref:
        """Return a reference to the current resource.

        :return: a reference
        """
        return Ref(self.name)

    @property
    def properties(self) -> dict[str, Any]:
        """Return the resource properties dict.

        :return: the resources Properties key value for the current resource.
        """
        return {}

    def export(self) -> dict:
        """Export resource as a template fragment.

        :return: the dict representing the resources. The resulting dict can
            be serialized using Yaml to get a valid CloudFormation template
            fragment
        """
        result = {"Type": self.kind.value, "Properties": self.properties}
        if self.depends is not None:
            result["DependsOn"] = self.depends  # type: ignore
        if self.metadata:
            result["Metadata"] = self.metadata
        return result

    def create_data_dir(self, root_dir: str) -> None:
        """Put data in root_dir before export to S3 bucket referenced by the stack.

        :param root_dir: local directory in which data should be stored. Data will
            be then uploaded to an S3 bucket accessible from the template.
        """


class StackEventOperation(Enum):
    """Operations associated with stack events."""

    create = "CREATE"
    delete = "DELETE"
    update = "UPDATE"
    update_rollback = "UPDATE_ROLLBACK"
    import_resource = "IMPORT"
    import_rollback = "IMPORT_ROLLBACK"
    rollback = "ROLLBACK"
    review = "REVIEW"
    export = "EXPORT"
    export_rollback = "EXPORT_ROLLBACK"

    def __str__(self) -> str:
        """Return string representation of the operation."""
        return {
            "CREATE": "creation",
            "DELETE": "deletion",
            "UPDATE": "update",
            "IMPORT": "import",
            "IMPORT_ROLLBACK": "import rollback",
            "UPDATE_ROLLBACK": "update rollback",
            "ROLLBACK": "rollback",
            "REVIEW": "review",
            "EXPORT": "export",
            "EXPORT_ROLLBACK": "export rollback",
        }[self.value]


class StackEventState(Enum):
    """Operation states associated with stack events."""

    in_progress = "IN_PROGRESS"
    failed = "FAILED"
    complete = "COMPLETE"
    complete_cleanup_in_progress = "COMPLETE_CLEANUP_IN_PROGRESS"
    skipped = "SKIPPED"

    def __str__(self) -> str:
        """Return string representation of the state."""
        return {
            "IN_PROGRESS": "started",
            "FAILED": "failed",
            "COMPLETE": "completed",
            "COMPLETE_CLEANUP_IN_PROGRESS": "cleanup started",
            "SKIPPED": "skipped",
        }[self.value]


class StackEventStatus:
    """Stack event status.

    This represents the combination of an operation and its current state

    :ivar operation: the operation name
    :ivar state: the operation state
    """

    def __init__(self, operation: StackEventOperation, state: StackEventState) -> None:
        """Initialize a stack event status.

        :param operation: an operation
        :param state: an operation state
        """
        self.operation = operation
        self.state = state

    @classmethod
    def from_str(cls, event_status_str: str) -> StackEventStatus:
        """Create a StackEventStatus based on string returned by AWS CFN.

        :param event_status_str: a string representing the status
        :return: a StackEventStatus
        """
        match = re.fullmatch(
            r"(CREATE|DELETE|UPDATE|EXPORT_ROLLBACK|EXPORT|IMPORT_ROLLBACK|IMPORT"
            r"|UPDATE_ROLLBACK|ROLLBACK|REVIEW)_"
            r"(IN_PROGRESS|FAILED|COMPLETE_CLEANUP_IN_PROGRESS|COMPLETE|SKIPPED)",
            event_status_str,
        )
        assert match is not None, f"invalid event status {event_status_str}"
        return cls(
            operation=StackEventOperation(match.group(1)),
            state=StackEventState(match.group(2)),
        )

    def __str__(self) -> str:
        """Return string representation of the stack status."""
        return f"{self.operation} {self.state}"


class StackEvent:
    """A stack event (see describe_stack_events API)."""

    def __init__(  # noqa: PLR0913
        self,
        stack_id: str,
        event_id: str,
        stack_name: str,
        logical_resource_id: str,
        physical_resource_id: str,
        resource_type: str,
        timestamp: datetime,
        resource_status: StackEventStatus,
        client_token: str | None = None,
        resource_status_reason: str = "",
        resource_properties: str = "",
    ) -> None:
        """Create a stack event."""
        self.stack_id = stack_id
        self.event_id = event_id
        self.stack_name = stack_name
        self.logical_resource_id = logical_resource_id
        self.physical_resource_id = physical_resource_id
        self.resource_type = resource_type
        self.timestamp = timestamp
        self.resource_status = resource_status
        self.client_token = client_token
        self.resource_status_reason = resource_status_reason
        self.resource_properties = resource_properties

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StackEvent:
        """Create a stack event from a dict as returned by AWS API."""
        return cls(
            stack_id=data["StackId"],
            event_id=data["EventId"],
            stack_name=data["StackName"],
            logical_resource_id=data["LogicalResourceId"],
            physical_resource_id=data["PhysicalResourceId"],
            resource_type=data["ResourceType"],
            timestamp=data["Timestamp"],
            resource_status=StackEventStatus.from_str(data["ResourceStatus"]),
            client_token=data.get("ClientRequestToken"),
            resource_status_reason=data.get("ResourceStatusReason", ""),
            resource_properties=data.get("ResourceProperties", ""),
        )

    def __str__(self) -> str:
        """Return string representation of the stack event."""
        return (
            f"{self.logical_resource_id:<32}: {self.resource_type:<32}: "
            f"{self.resource_status!s:<16} ({self.resource_status_reason})"
        )


class Stack:
    """A CloudFormation stack."""

    def __init__(
        self,
        name: str,
        description: str | None = None,
        cfn_role_arn: str | None = None,
        s3_bucket: str | None = None,
        s3_key: str | None = None,
    ) -> None:
        """Initialize a stack.

        :param name: stack name
        :param description: a description of the stack
        :param cfn_role_arn: Arn of the role to be assumed by cloudformation. If
            None then use user role. In the future role_arn should be mandatory in
            order to avoid giving users too much rights.
        :param s3_bucket: s3 bucket used to store data needed by the stack
        :param s3_key: s3 prefix in s3_bucket in which data is stored
        """
        assert re.match(VALID_STACK_NAME, name), f"invalid stack name: {name}"
        assert len(name) <= VALID_STACK_NAME_MAX_LEN, f"invalid stack name: {name}"
        self.resources: dict[str, Resource | Stack] = {}
        self.name = name

        # In most cfn calls name and id can be used for StackName parameter. On first
        # call to state the real stack_id will be stored in self.stack_id ensuring
        # that the stack can be still refered to even when operation like delete are
        # used.
        self.stack_id = name
        self.description = description
        self.s3_bucket = s3_bucket
        self.s3_key = s3_key

        # Emit a warning to the user if no role is passed for Cloud Formation
        if cfn_role_arn is None:
            logger.warning(
                "Consider using a separate role for CloudFormation to "
                "reduce permissions needed by the entity in charge of "
                "deploying the stack (see Stack cfn_role_arn parameter)"
            )
        self.cfn_role_arn = cfn_role_arn
        self.creation_date = datetime.now(tz=UTC).timestamp()

        # The uuid is used by create and create_change_set. It allows then
        # to track for example events associated with that deployment
        self.uuid = str(uuid.uuid1(clock_seq=int(1000 * time.time())))
        self.latest_read_event: StackEvent | None = None

    def add(self, element: Stack | Resource) -> Self:
        """Add a resource or merge a stack.

        :param element: if a resource add the resource to the stack. If a stack
            merge its resources into the current stack.
        :return: the current stack
        """
        assert isinstance(element, (Resource, Stack)), (
            f"a resource or a stack is expected. got {element}"
        )
        assert element.name not in self.resources, (
            f"resource already exist: {element.name}"
        )
        self.resources[element.name] = element
        return self

    def __iadd__(self, element: Stack | Resource) -> Self:
        """Add a resource or merge a stack.

        :param element: if a resource add the resource to the stack. If a stack
            merge its resources into the current stack.
        :return: the current stack
        """
        return self.add(element)

    def __getitem__(self, key: str) -> Resource | Stack:
        """Return a resource by its logical name.

        :param key: the logical resource name
        :return: the resource or nested stack
        :raise KeyError: if the resource does not exist
        """
        if key not in self.resources:
            raise KeyError
        return self.resources[key]

    def __contains__(self, key: str) -> bool:
        """Check whether a resource exists in the stack.

        :param key: the logical resource name
        :return: True if the resource exists
        """
        return key in self.resources

    def create_data_dir(self, root_dir: str) -> None:
        """Populate data directory that will be exported into a S3 bucket for the stack.

        :param root_dir: temporary local directory
        """
        for resource in self.resources.values():
            resource.create_data_dir(root_dir)

    def export(self) -> dict:
        """Export stack as dict.

        :return: a dict that can be serialized as YAML to produce a template
        """
        resources = {}
        for resource in self.resources.values():
            if isinstance(resource, Resource):
                assert resource.name not in resources
                resources[resource.name] = resource.export()
            else:
                # resource is a stack
                stack_resources = resource.export()["Resources"]
                for k, v in stack_resources.items():
                    assert k not in resources
                    resources[k] = v

        result = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
        if self.description is not None:
            result["Description"] = self.description
        return result

    @property
    def body(self) -> str:
        """Export stack as a CloudFormation template.

        :return: a valid CloudFormation template
        """
        return yaml.dump(self.export(), Dumper=CFNYamlDumper)

    @client("cloudformation")
    def create(
        self,
        client: CloudFormationClient,
        url: str | None = None,
        *,
        wait: bool = False,
    ) -> None:
        """Create a stack.

        :param client: a botocore client
        param url: url of the template body in S3. When not None this suppose
            the user has uploaded the template body on S3 first at the given
            url. Use S3 to refer to the template body rather than using inline
            version allows to use template of size up to 500Ko instead of
            50Ko.
        :param wait: if True wait for creation completion
        """
        parameters: CreateStackInputTypeDef = {
            "StackName": self.name,
            "Capabilities": ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
        }

        if url is None:
            parameters["TemplateBody"] = self.body
        else:
            parameters["TemplateURL"] = url

        if self.cfn_role_arn is not None:
            parameters["RoleARN"] = self.cfn_role_arn

        parameters["ClientRequestToken"] = self.uuid
        client.create_stack(**parameters)
        # A newly created stack has no event history to skip.
        self.latest_read_event = None

        if wait:
            logger.info("Waiting for stack creation...")
            logger.info(f"Done (status: {self.wait()})")

    @client("cloudformation")
    def wait(self, client: CloudFormationClient) -> str:
        """Wait for the stack operation to complete.

        :param client: the CloudFormation client
        :return: the final stack status string
        """
        del client  # client is not used but is required by the decorator
        status = self.state()
        while status["StackStatus"] in _TRANSIENT_STACK_STATUSES:
            for event in self.events(mark_as_read=True):
                logger.info(str(event))
            time.sleep(5.0)
            status = self.state()

        # Get last events
        for event in self.events(mark_as_read=True):
            logger.info(str(event))
        return status["StackStatus"]

    def exists(self) -> bool:
        """Check if a given stack exists.

        :return: True if it does, False otherwise
        """
        try:
            self.state()
        except Exception:  # noqa: BLE001
            return False
        return True

    @client("cloudformation")
    def state(self, client: CloudFormationClient) -> StackTypeDef:
        """Return state of the stack on AWS."""
        result = client.describe_stacks(StackName=self.stack_id)["Stacks"][0]
        if self.stack_id != result["StackId"]:
            self.stack_id = result["StackId"]
        return result

    @client("cloudformation")
    def validate(
        self, client: CloudFormationClient, url: str | None = None
    ) -> ValidateTemplateOutputTypeDef:
        """Validate a template.

        :param client: a botocore client
        param url: url of the template body in S3. When not None this suppose
            the user has uploaded the template body on S3 first at the given
            url. Use S3 to refer to the template body rather than using inline
            version allows to use template of size up to 500Ko instead of
            50Ko.
        """
        if url is None:
            return client.validate_template(TemplateBody=self.body)
        return client.validate_template(TemplateURL=url)

    @client("cloudformation")
    def create_change_set(
        self, name: str, client: CloudFormationClient, url: str | None = None
    ) -> CreateChangeSetOutputTypeDef:
        """Create a change set.

        This creates a difference between the state of the stack on AWS servers
        and the current one generated with e3-aws.

        :param client: a botocore client. This parameter is handled by the
            decorator
        :param name: name of the changeset
        :param url: url of the template body in S3. When not None this suppose
            the user has uploaded the template body on S3 first at the given
            url. Use S3 to refer to the template body rather than using inline
            version allows to use template of size up to 500Ko instead of
            50Ko.
        """
        parameters: CreateChangeSetInputTypeDef = {
            "ChangeSetName": name,
            "StackName": self.name,
            "Capabilities": ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
        }

        if self.cfn_role_arn is not None:
            parameters["RoleARN"] = self.cfn_role_arn

        if url is None:
            parameters["TemplateBody"] = self.body
            return client.create_change_set(**parameters)

        parameters["TemplateURL"] = url
        return client.create_change_set(**parameters)

    @client("cloudformation")
    def describe_change_set(
        self, name: str, client: CloudFormationClient
    ) -> DescribeChangeSetOutputTypeDef:
        """Describe a change set.

        Retrieve status of a given changeset

        :param client: a botocore client
        :param name: name of the changeset
        :type name: str
        """
        return client.describe_change_set(ChangeSetName=name, StackName=self.name)

    @client("cloudformation")
    def delete_change_set(
        self, name: str, client: CloudFormationClient
    ) -> dict[str, Any]:
        """Delete a change set.

        :param client: a botocore client
        :type client: botocore.client.Client
        :param name: name of the changeset
        :type name: str
        """
        return client.delete_change_set(ChangeSetName=name, StackName=self.name)

    @client("cloudformation")
    def delete(self, client: CloudFormationClient, *, wait: bool = False) -> None:
        """Delete a stack.

        Delete a stack. Note that operation is aynchron

        :param client: a botocore client
        :type client: botocore.client.Client
        :param wait: if True wait for complete deletion
        """
        # Ensure to fill stack_id
        try:
            self.state()
        except Exception:
            logger.exception(f"Stack {self.name} does not exist")
            return

        if wait:
            self._reset_event_cursor(client)
        client.delete_stack(StackName=self.name, ClientRequestToken=self.uuid)
        if wait:
            logger.info("Wait for stack deletion")
            logger.info(f"Done (status: {self.wait()})")

    def _reset_event_cursor(self, client: CloudFormationClient) -> None:
        """Save the first event older than the newest timestamp group."""
        latest_timestamp: datetime | None = None
        for element in Iterate["StackEventTypeDef"](
            client.describe_stack_events, key="StackEvents", StackName=self.stack_id
        ):
            if latest_timestamp is None:
                latest_timestamp = element["Timestamp"]
            elif element["Timestamp"] != latest_timestamp:
                self.latest_read_event = StackEvent.from_dict(element)
                return

        # Without an older event, keep the whole newest group eligible for polling.
        self.latest_read_event = None

    @client("cloudformation")
    def events(
        self,
        client: CloudFormationClient,
        *,
        failed_only: bool = False,
        mark_as_read: bool = True,
    ) -> Iterator[StackEvent]:
        """Yield unread events for this operation, newest first.

        Before deletion or change-set execution, the cursor is set to the first
        event older than the newest timestamp group. Polling stops at or before
        the cursor's timestamp, regardless of the event's operation token, so
        older history is not fetched. Only events matching this stack's UUID
        are yielded. Without a cursor, all history is scanned.

        :param failed_only: return only failed events
        :param mark_as_read: advance the cursor to the newest fetched event,
            even if filtered out; subsequent calls skip its timestamp and older
            events. Empty polls leave the cursor unchanged.
        """
        latest_read_event = self.latest_read_event

        for index, element in enumerate(
            Iterate["StackEventTypeDef"](
                client.describe_stack_events, key="StackEvents", StackName=self.stack_id
            )
        ):
            event = StackEvent.from_dict(element)

            if (
                latest_read_event is not None
                and event.timestamp <= latest_read_event.timestamp
            ):
                # Check before filtering: the boundary may belong to another operation.
                break

            # Update marker for last event read
            if mark_as_read and index == 0:
                self.latest_read_event = event

            if event.client_token != self.uuid:
                # Event is not associated with current operations. Skip
                continue
            elif failed_only and event.resource_status != StackEventState.failed:
                continue
            else:
                yield event

    @client("cloudformation")
    def cost(self, client: CloudFormationClient) -> EstimateTemplateCostOutputTypeDef:
        """Compute cost of the stack (estimation).

        :param client: a botocore client
        """
        return client.estimate_template_cost(TemplateBody=self.body)

    @client("cloudformation")
    def execute_change_set(
        self, client: CloudFormationClient, changeset_name: str, *, wait: bool = False
    ) -> None:
        """Execute a changeset.

        :param client: a botocore client
        :param changeset_name: name of the changeset to apply
        :param wait: whether to wait for the completion of the command
        """
        if wait:
            self._reset_event_cursor(client)
        client.execute_change_set(
            ChangeSetName=changeset_name,
            StackName=self.name,
            ClientRequestToken=self.uuid,
        )

        if wait:
            logger.info("Waiting for stack update...")
            logger.info(f"Done (status: {self.wait()})")

    @client("cloudformation")
    def resource_status(
        self, client: CloudFormationClient, *, in_progress_only: bool = True
    ) -> dict[str, ResourceStatusType]:
        """Return status of each resources of the stack.

        The state of the stack taken is the one pushed on AWS (after a call
        to create for example).

        :param client: a botocore client
        :param in_progress_only: if True return only resources that are in
            one of the "PROGRESS" state (deletion, creation, ...)
        :return: a dict associating a resource logical name to a status name
        """
        aws_result = client.describe_stack_resources(StackName=self.name)
        assert "StackResources" in aws_result
        result = {}
        for res in aws_result["StackResources"]:
            if (
                res["ResourceStatus"] in _TRANSIENT_RESOURCE_STATUSES
                or not in_progress_only
            ):
                result[res["LogicalResourceId"]] = res["ResourceStatus"]
        return result

    @client("cloudformation")
    def enable_termination_protection(self, client: CloudFormationClient) -> None:
        """Enable termination protection for a stack."""
        aws_result = self.state()
        if aws_result["EnableTerminationProtection"]:
            print("Stack termination protection is already enabled")
            return

        aws_result = client.update_termination_protection(
            EnableTerminationProtection=True, StackName=self.name
        )
        assert "StackId" in aws_result
        print("Stack termination protection enabled")

    @client("cloudformation")
    def set_stack_policy(
        self, stack_policy_body: str, client: CloudFormationClient
    ) -> None:
        """Set a stack policy.

        :param stack_policy_body: stack policy body to apply
        """
        aws_result = client.get_stack_policy(StackName=self.name)

        if stack_policy_body != aws_result["StackPolicyBody"]:
            print("Stack policy has been modified")

            client.set_stack_policy(
                StackName=self.name, StackPolicyBody=stack_policy_body
            )
        else:
            print("Stack policy already up-to-date")
