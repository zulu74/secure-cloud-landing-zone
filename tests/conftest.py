"""Environment is set before moto/boto3 are imported by any test module."""
import os
import sys
from pathlib import Path

# moto only ships the AWS-managed policies (AdministratorAccess, ...) when asked to.
os.environ["MOTO_IAM_LOAD_MANAGED_POLICIES"] = "true"
os.environ.update(
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    AWS_DEFAULT_REGION="eu-west-1",
)
os.environ.pop("AWS_ENDPOINT_URL", None)  # never let a developer's LocalStack leak into unit tests

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
