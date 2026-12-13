import pytest
from pydantic import ValidationError
from app.core.config import Settings

@pytest.mark.parametrize('environment', ['staging', 'production'])
@pytest.mark.parametrize('secret', ['short', 'CHANGE_ME_TO_A_LONG_RANDOM_VALUE'])
def test_insecure_deployed_secret_rejected(environment, secret):
    with pytest.raises(ValidationError):
        Settings(ENVIRONMENT=environment, JWT_SECRET_KEY=secret)
