"""Provide AWS environment, session, and credential management."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import urllib.parse
from datetime import datetime

try:
    from datetime import UTC
except ImportError:
    # Python < 3.11 does not have datetime.UTC
    from datetime import timezone

    UTC = timezone.utc

from uuid import uuid4

import boto3
import botocore.client
import botocore.session
import requests
import requests.auth
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.stub import Stubber

from e3.env import Env
from e3.error import E3Error
from e3.os.process import Run

from typing import TYPE_CHECKING, Generic, Literal, TypeVar, cast, overload

T = TypeVar("T")

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from types import TracebackType

    from botocore.credentials import Credentials
    from types_boto3_acm_pca import ACMPCAClient
    from types_boto3_apigateway import APIGatewayClient
    from types_boto3_autoscaling import AutoScalingClient
    from types_boto3_bedrock_agent import AgentsforBedrockClient
    from types_boto3_cloudformation import CloudFormationClient
    from types_boto3_cloudfront import CloudFrontClient
    from types_boto3_cloudwatch import CloudWatchClient
    from types_boto3_dynamodb import DynamoDBClient
    from types_boto3_ec2 import EC2Client
    from types_boto3_ecr import ECRClient
    from types_boto3_ecs import ECSClient
    from types_boto3_iam import IAMClient
    from types_boto3_lambda import LambdaClient
    from types_boto3_logs import CloudWatchLogsClient
    from types_boto3_organizations import OrganizationsClient
    from types_boto3_pricing import PricingClient
    from types_boto3_route53 import Route53Client
    from types_boto3_s3 import S3Client
    from types_boto3_scheduler import EventBridgeSchedulerClient
    from types_boto3_secretsmanager import SecretsManagerClient
    from types_boto3_sesv2 import SESV2Client
    from types_boto3_sns import SNSClient
    from types_boto3_ssm import SSMClient
    from types_boto3_sts import STSClient
    from types_boto3_sts.type_defs import AssumeRoleRequestTypeDef

    from typing import Any, ParamSpec, TypedDict

    P = ParamSpec("P")

    class AWSCredentials(TypedDict, total=False):
        """Annotate a dict containing AWS credentials.

        :cvar Version: credentials format version
        :cvar AccessKeyId: access key ID that identifies the temporary security
            credentials
        :cvar SecretAccessKey: secret access key that can be used to sign requests
        :cvar SessionToken: token that users must pass to the service API to use
            the temporary credentials
        :cvar Expiration: date on which the current credentials expire
        """

        Version: int
        AccessKeyId: str
        SecretAccessKey: str
        SessionToken: str
        Expiration: datetime


class NoSessionCredentialsError(E3Error):
    """Represent an error raised when no session credentials are available."""


class AWSSessionRunError(E3Error):
    """Represent an error raised when an AWS session command fails."""

    def __init__(self, message: str, origin: str, process: Run | None = None) -> None:
        """Initialize an AWSSessionRunError.

        :param message: the exception message
        :param origin: the name of the function, class, or module having raised
        :param process: process that failed
        """
        super().__init__(message, origin)
        self.origin = origin
        self.message = message
        self.process = process


class Session:
    """Handle AWS session and clients."""

    def __init__(
        self,
        regions: list[str] | None = None,
        *,
        stub: bool = False,
        profile: str | None = None,
        credentials: AWSCredentials | None = None,
    ) -> None:
        """Initialize an AWS session.

        Once initialized AWS environment can be accessed from Env().aws_env

        :param regions: list of regions to work on. The first region is
            considered as the default region. This parameter should be provided
            if AWS environment variables are not used to specified the region
        :param stub: if True clients are necessarily stubbed
        :param profile: profile name
        :param credentials: AWS credentials dictionary containing the
            following keys: AccessKeyId, SecretAccessKey, SessionToken
            as returned by ``assume_role``
        """
        self._expiration: datetime | None = None
        if profile is not None or credentials is None:
            self.session = botocore.session.Session(profile=profile)
        else:
            self.session = botocore.session.Session()
            self.session.set_credentials(
                access_key=credentials["AccessKeyId"],
                secret_key=credentials["SecretAccessKey"],
                token=credentials["SessionToken"],
            )
            # Know only for sessions built from an explicit credentials dict.
            self._expiration = credentials.get("Expiration")

        self.profile = profile
        if regions is None:
            # the value return below is ('region', 'AWS_DEFAULT_REGION', None, None)
            # See botocore/configprovider.py
            region_variable = self.session.SESSION_VARIABLES["region"][1]
            region = os.environ.get(region_variable, "")
            if not region:
                msg = (
                    "region should be specified either using regions "
                    "parameter or using AWS environment variables"
                )
                raise ValueError(msg)
            self.regions = [region]
        else:
            self.regions = regions

        self.default_region = self.regions[0]

        self.force_stub = stub
        # Clients per regions per services
        self.clients: dict[str, dict[str, botocore.client.BaseClient]] = {}
        # Stubbers per regions per services
        self.stubbers: dict[str, dict[str, Stubber]] = {}

        self._account_alias: str | None = None

        self._identity: dict[str, str] | None = None

    def assume_role(
        self,
        role_arn: str,
        role_session_name: str,
        session_duration: int | None = None,
    ) -> Session:
        """Return a session with ``role_arn`` credentials.

        :param role_arn: ARN of the role to assume
        :param role_session_name: a name to associate with the created
            session
        :param session_duration: session duration in seconds or None for
            default
        :return: a Session instance
        :rtype: Session
        """
        credentials = self.assume_role_get_credentials(
            role_arn, role_session_name, session_duration=session_duration
        )
        return Session(regions=self.regions, credentials=credentials)

    def assume_role_get_credentials(
        self,
        role_arn: str,
        role_session_name: str,
        session_duration: int | None = None,
        *,
        as_env_var: bool = False,
    ) -> AWSCredentials:
        """Return credentials for ``role_arn``.

        :param role_arn: ARN of the role to assume
        :param role_session_name: a name to associate with the created
            session
        :param session_duration: session duration in seconds or None for
            default
        :param as_env_var: if set to True the returned credentials dictionnary
            keys are translated to be compatible to update os.environ.
        """
        client = self.client("sts", region=self.regions[0])
        arguments: AssumeRoleRequestTypeDef = {
            "RoleArn": role_arn,
            "RoleSessionName": role_session_name,
        }
        if session_duration is not None:
            arguments["DurationSeconds"] = session_duration

        # If AWS_MFA_DEVICE is in the environment ask user for OTP
        if "AWS_MFA_DEVICE" in os.environ:  # all: no cover
            arguments["SerialNumber"] = os.environ["AWS_MFA_DEVICE"]
            otp = input("Enter MFA code: ")
            arguments["TokenCode"] = otp

        response = client.assume_role(**arguments)

        credentials = cast("AWSCredentials", response["Credentials"])
        if as_env_var:
            key_to_envvar = {
                "AccessKeyId": "AWS_ACCESS_KEY_ID",
                "SecretAccessKey": "AWS_SECRET_ACCESS_KEY",
                "SessionToken": "AWS_SESSION_TOKEN",
            }
            credentials = cast(
                "AWSCredentials",
                {
                    key_to_envvar[k]: v
                    for k, v in credentials.items()
                    if k in key_to_envvar
                },
            )

        return credentials

    @property
    def account_alias(self) -> str:
        """Return current account alias."""
        if self._account_alias is None:
            client = self.client("iam", region="us-east-1")
            aliases = client.list_account_aliases()["AccountAliases"]
            if aliases:
                # Even if the API return a list there currently only one
                # alias possible
                self._account_alias = aliases[0]
            else:
                self._account_alias = ""
        return self._account_alias

    @property
    def identity(self) -> dict[str, str]:
        """Return identity information."""
        if self._identity is None:
            sts_client = self.client("sts")
            resp = sts_client.get_caller_identity()
            self._identity = {
                "UserId": resp.get("UserId", ""),
                "Account": resp.get("Account", ""),
                "Arn": resp.get("Arn", ""),
            }

        return self._identity

    @property
    def expiration(self) -> datetime | None:
        """Return credentials expiration date.

        Know only for sessions built from an explicit credentials dict.
        """
        return self._expiration

    def is_expired(self) -> bool:
        """Return True if this session's credentials are known to be expired."""
        if self._expiration is None:
            return False
        return datetime.now(UTC) >= self._expiration

    def stub(self, name: str, region: str | None = None) -> Stubber:
        """Return stub for a given client.

        Note that if the client does not exist yet it will be created.

        :param name: client name
        :param region: region associated with the client. If None the default
            region is taken.
        :return: the stub instance
        """
        if region is None:
            region = self.default_region

        if name not in self.clients or region not in self.clients[name]:
            # Create client
            self.client(name, region)
        if name not in self.stubbers:
            self.stubbers[name] = {}
        if region not in self.stubbers[name]:
            self.stubbers[name][region] = Stubber(self.clients[name][region])
            self.stubbers[name][region].activate()

        return self.stubbers[name][region]

    def get_credentials(self) -> Credentials:
        """Return the :class:`botocore.credential.Credential` object of this session.

        :raises NoSessionCredentialsError: if the credentials are None
        """
        credentials = self.session.get_credentials()
        if credentials is None:
            msg = "no credentials found in botocore session"
            raise NoSessionCredentialsError(msg, origin="Session.get_credentials")
        return credentials

    def to_boto3(self) -> boto3.Session:
        """Return boto3 session initialized from current botocore session."""
        credentials = self.get_credentials()
        frozen_credentials = credentials.get_frozen_credentials()
        return boto3.Session(
            aws_access_key_id=frozen_credentials.access_key,
            aws_secret_access_key=frozen_credentials.secret_key,
            aws_session_token=frozen_credentials.token,
            region_name=self.default_region,
            profile_name=self.profile,
        )

    @overload
    def client(
        self, name: Literal["acm-pca"], region: str | None = ...
    ) -> ACMPCAClient: ...

    @overload
    def client(
        self, name: Literal["apigateway"], region: str | None = ...
    ) -> APIGatewayClient: ...

    @overload
    def client(
        self, name: Literal["autoscaling"], region: str | None = ...
    ) -> AutoScalingClient: ...

    @overload
    def client(self, name: Literal["s3"], region: str | None = ...) -> S3Client: ...

    @overload
    def client(
        self, name: Literal["scheduler"], region: str | None = ...
    ) -> EventBridgeSchedulerClient: ...

    @overload
    def client(
        self, name: Literal["secretsmanager"], region: str | None = ...
    ) -> SecretsManagerClient: ...

    @overload
    def client(
        self, name: Literal["sesv2"], region: str | None = ...
    ) -> SESV2Client: ...

    @overload
    def client(self, name: Literal["sns"], region: str | None = ...) -> SNSClient: ...

    @overload
    def client(self, name: Literal["ssm"], region: str | None = ...) -> SSMClient: ...

    @overload
    def client(self, name: Literal["sts"], region: str | None = ...) -> STSClient: ...

    @overload
    def client(
        self, name: Literal["bedrock-agent"], region: str | None = ...
    ) -> AgentsforBedrockClient: ...

    @overload
    def client(
        self, name: Literal["cloudformation"], region: str | None = ...
    ) -> CloudFormationClient: ...

    @overload
    def client(
        self, name: Literal["cloudfront"], region: str | None = ...
    ) -> CloudFrontClient: ...

    @overload
    def client(
        self, name: Literal["cloudwatch"], region: str | None = ...
    ) -> CloudWatchClient: ...

    @overload
    def client(
        self, name: Literal["dynamodb"], region: str | None = ...
    ) -> DynamoDBClient: ...

    @overload
    def client(self, name: Literal["ec2"], region: str | None = ...) -> EC2Client: ...

    @overload
    def client(self, name: Literal["ecr"], region: str | None = ...) -> ECRClient: ...

    @overload
    def client(self, name: Literal["ecs"], region: str | None = ...) -> ECSClient: ...

    @overload
    def client(self, name: Literal["iam"], region: str | None = ...) -> IAMClient: ...

    @overload
    def client(
        self, name: Literal["lambda"], region: str | None = ...
    ) -> LambdaClient: ...

    @overload
    def client(
        self, name: Literal["logs"], region: str | None = ...
    ) -> CloudWatchLogsClient: ...

    @overload
    def client(
        self, name: Literal["organizations"], region: str | None = ...
    ) -> OrganizationsClient: ...

    @overload
    def client(
        self, name: Literal["pricing"], region: str | None = ...
    ) -> PricingClient: ...

    @overload
    def client(
        self, name: Literal["route53"], region: str | None = ...
    ) -> Route53Client: ...

    @overload
    def client(
        self, name: str, region: str | None = ...
    ) -> botocore.client.BaseClient: ...

    def client(
        self, name: str, region: str | None = None
    ) -> (
        S3Client
        | EventBridgeSchedulerClient
        | SecretsManagerClient
        | SESV2Client
        | SNSClient
        | SSMClient
        | STSClient
        | ACMPCAClient
        | AgentsforBedrockClient
        | APIGatewayClient
        | AutoScalingClient
        | CloudFormationClient
        | CloudFrontClient
        | CloudWatchClient
        | CloudWatchLogsClient
        | DynamoDBClient
        | EC2Client
        | ECRClient
        | ECSClient
        | IAMClient
        | LambdaClient
        | OrganizationsClient
        | PricingClient
        | Route53Client
        | botocore.client.BaseClient
    ):
        """Get a client.

        :param name: client name
        :param region: region associated with the client. If None the default
            region is taken.
        :return: a client instance
        """
        if region is None:
            region = self.default_region

        assert region is not None, "no region or default_region set"

        if name not in self.clients:
            self.clients[name] = {}
            self.stubbers[name] = {}

        if region not in self.clients[name]:
            self.clients[name][region] = self.session.create_client(
                name, region_name=region
            )
            if self.force_stub:
                self.stubbers[name][region] = Stubber(self.clients[name][region])
                self.stubbers[name][region].activate()

        return self.clients[name][region]

    def run(
        self,
        cmd: list[str],
        role_arn: str,
        session_duration: int,
        **kwargs: Any,  # noqa: ANN401
    ) -> Run:
        """Execute a command with credentials to assume role role_arn.

        :param cmd: command to execute
        :role_arn: Arn of the role to be used by the command
        :session_duration: session duration in seconds or None for default
        :param kwargs: additional parameters to provide to e3.os.process.Run
        :return: Result of the call to Run for the command
        """
        credentials = self.assume_role_get_credentials(
            role_arn, "aws_run_session", session_duration, as_env_var=True
        )

        if "env" not in kwargs:
            if "ignore_environ" not in kwargs:
                kwargs["ignore_environ"] = False
            kwargs["env"] = credentials
        else:
            kwargs["env"] = dict(kwargs["env"]).update(credentials)

        aws_p = Run(cmd, **kwargs)

        if aws_p.status:
            msg = f"{cmd} failed (exit status: {aws_p.status})"
            raise AWSSessionRunError(
                msg,
                origin="aws_session_cli_cmd",
                process=aws_p,
            )
        return aws_p


class AWSEnv(Session):
    """Handle AWS session and clients."""

    def __init__(
        self,
        regions: list[str] | None = None,
        *,
        stub: bool = False,
        profile: str | None = None,
    ) -> None:
        """Initialize an AWS session.

        Once intialized AWS environment can be accessed from Env().aws_env

        :param regions: list of regions to work on. The first region is
            considered as the default region.
        :param stub: if True clients are necessarily stubbed
        :param profile: profile name
        """
        super().__init__(regions=regions, stub=stub, profile=profile)
        env = Env()
        env.aws_env = self


class DefaultRegion:
    """Context manager used to set a default region."""

    def __init__(self, region: str) -> None:
        """Initialize context manager.

        :param region: default region
        """
        aws_env = Env().aws_env

        self.previous_region = aws_env.default_region
        self.default_region = region

    def __enter__(self) -> None:
        """Enter the default region context."""
        Env().aws_env.default_region = self.default_region

    def __exit__(
        self,
        _type: type[BaseException] | None,
        _value: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        """Exit the default region context."""
        del _type, _value, _tb
        Env().aws_env.default_region = self.previous_region


def session() -> Callable[[Callable[P, T]], Callable[P, T]]:
    """Decorate a function to handle automatically AWS session retrieval.

    The function in input should take a mandatory argument called session.

    :param name: session name
    :type name: str
    """

    def decorator(func: Callable[P, T]) -> Callable[P, T]:
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
            if "session" in kwargs:
                session = kwargs.get("session")
                del kwargs["session"]
            else:
                session = Env().aws_env
            kwargs["session"] = session
            return func(*args, **kwargs)

        return wrapper

    return decorator


def assume_profile_main() -> None:
    """Generate shell commands to set credentials for a profile."""
    argument_parser = argparse.ArgumentParser()
    argument_parser.add_argument(
        "--json", action="store_true", help="Output credentials as JSON"
    )
    argument_parser.add_argument("profile")
    args = argument_parser.parse_args()

    # Frozen credentials returns a tuple so we need to convert it to
    # the same dict as in assume_role_main
    var_to_key = {
        "access_key": "AccessKeyId",
        "secret_key": "SecretAccessKey",
        "token": "SessionToken",
    }

    key_to_envvar = {
        "AccessKeyId": "AWS_ACCESS_KEY_ID",
        "SecretAccessKey": "AWS_SECRET_ACCESS_KEY",
        "SessionToken": "AWS_SESSION_TOKEN",
    }

    session_creds = boto3.Session(
        region_name="eu-west-1",
        profile_name=args.profile,
    ).get_credentials()
    if session_creds is None:
        msg = "No credentials found"
        raise RuntimeError(msg)

    frozen_credentials = session_creds.get_frozen_credentials()

    credentials = {v: getattr(frozen_credentials, k) for k, v in var_to_key.items()}

    if args.json:
        print(json.dumps(credentials))
    else:
        credentials = {
            key_to_envvar[k]: v for k, v in credentials.items() if k in key_to_envvar
        }
        for k, v in credentials.items():
            print(f"export {k}={v}")


def assume_role_main() -> None:
    """Generate shell commands to set credentials for a role."""
    argument_parser = argparse.ArgumentParser()
    argument_parser.add_argument(
        "--json", action="store_true", help="Output credentials as JSON"
    )
    argument_parser.add_argument(
        "--role-session-name",
        help="Role session name, by default a random value is generated",
    )
    argument_parser.add_argument("--session-duration")
    argument_parser.add_argument("role_arn")
    args = argument_parser.parse_args()

    key_to_envvar = {
        "AccessKeyId": "AWS_ACCESS_KEY_ID",
        "SecretAccessKey": "AWS_SECRET_ACCESS_KEY",
        "SessionToken": "AWS_SESSION_TOKEN",
    }

    s = Session(regions=["eu-west-1"])
    session_duration = args.session_duration
    if session_duration is not None:
        session_duration = int(session_duration)

    role_session_name = args.role_session_name or str(uuid4()).replace("-", "")

    credentials = s.assume_role_get_credentials(
        args.role_arn, role_session_name, session_duration=session_duration
    )
    credentials_float = credentials | {
        "Expiration": credentials["Expiration"].timestamp()
    }
    if args.json:
        print(json.dumps(credentials_float))
    else:
        credentials_float = {
            key_to_envvar[k]: v
            for k, v in credentials_float.items()
            if k in key_to_envvar
        }
        for k, v in credentials_float.items():
            print(f"export {k}={v}")


def iterate(fun: Callable, key: str, **kwargs: Any) -> Iterator[Any]:  # noqa: ANN401
    """Create an iterator other paginate botocore function.

    :param fun: the function to call
    :param key: the key in the returned data containing the elements
    :param kwargs: parameters passed to the function
    """
    result = fun(**kwargs)
    for data in result.get(key, []):
        yield data

    while result.get("NextToken"):
        result = fun(NextToken=result["NextToken"], **kwargs)
        for data in result.get(key, []):
            yield data


class Iterate(Generic[T]):
    """Typed iterator over paginated botocore responses.

    Wraps iterate and casts each element to T, allowing callers
    to obtain a properly typed iterator without importing AWS type stubs at
    runtime.
    """

    def __init__(self, fun: Callable, key: str, **kwargs: Any) -> None:  # noqa: ANN401
        """Initialize the iterator.

        :param fun: paginated botocore function to call
        :param key: key in the response dict that contains the items
        :param kwargs: additional keyword arguments forwarded to fun
        """
        self.it = iterate(fun=fun, key=key, **kwargs)

    def __iter__(self) -> Iterator[T]:
        """Iterate over the paginated results, casting each element to T."""
        yield from (cast("T", el) for el in self.it)


def name_to_id(name: str) -> str:
    """Convert a resource name to a resource id.

    The conversion is done by removing characters that are not alphanumeric as
    resource id must contain only alphanumeric character and first character and
    characters following a dash to uppercase for a better readability.
    """

    def replacement(match: re.Match[str]) -> str:
        """Return uppercased second character of the match."""
        return match.group(1)[1].upper()

    resource_id = re.sub(r"[^a-zA-Z0-9]", "", re.sub(r"(-[a-z])", replacement, name))
    return resource_id[0].upper() + resource_id[1:]


class IAMAuth(requests.auth.AuthBase):
    """Authorizer for the requests framework that use AWS Signature V4 protocol."""

    def __init__(
        self, session: Session, role: str | None = None, region: str | None = None
    ) -> None:
        """Initialize authorizer.

        :param session: an aws session
        :param role: if not None role to assume
        :param region: if None use default region (from session) otherwise use it as
            region
        """
        self.session = session
        self.role = role
        if region is None:
            self.region = self.session.default_region
        else:
            self.region = region

    def __call__(self, request: requests.PreparedRequest) -> requests.PreparedRequest:
        """See requests framework."""
        # The code does not implement the signature v4 protocol. It reuses parts of
        # botocore to do so. Botocore does not provide a generic interface to sign
        # a given request. So the following code create a temporary AWSRequest object
        # with the same parameters as the user request, sign it and then extract
        # the signature (i.e: the headers) that is re-injected into the user request.
        session = self.session
        if self.role is not None:
            session = self.session.assume_role(self.role, "iamauthsession")

        credentials = session.get_credentials().get_frozen_credentials()

        # Split back the url in order to be able to call AWSRequest
        aws_headers = dict(request.headers)
        key_to_delete = [
            key
            for key in aws_headers
            if key.lower() in ("accept", "accept-encoding", "connection")
        ]

        for key in key_to_delete:
            del aws_headers[key]

        parsed_url = urllib.parse.urlparse(request.url)
        aws_params = {
            str(k): ",".join(v)
            for k, v in urllib.parse.parse_qs(str(parsed_url.query)).items()
        }
        aws_url = urllib.parse.urlunparse(
            (
                str(parsed_url.scheme),
                str(parsed_url.netloc),
                str(parsed_url.path),
                str(parsed_url.params),
                "",
                "",
            )
        )

        # Compute the headers for the request
        aws_request = AWSRequest(
            method=request.method, url=aws_url, params=aws_params, headers=aws_headers
        )
        SigV4Auth(credentials, "execute-api", self.region).add_auth(aws_request)

        # Update request headers
        request.headers.update(aws_request.headers)
        return request
