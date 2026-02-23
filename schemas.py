import re
from marshmallow import Schema, fields, validate, ValidationError

def validate_password_complexity(password):
    """
    Validates that the password meets minimum security requirements:
    - At least 10 characters long
    - Contains at least one uppercase letter
    - Contains at least one lowercase letter
    - Contains at least one digit
    - Contains at least one special character
    """
    if len(password) < 10:
        raise ValidationError("Password must be at least 10 characters long.")
    if not re.search(r"[A-Z]", password):
        raise ValidationError("Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise ValidationError("Password must contain at least one lowercase letter.")
    if not re.search(r"\d", password):
        raise ValidationError("Password must contain at least one number.")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        raise ValidationError("Password must contain at least one special character.")

class UserRegistrationSchema(Schema):
    """
    Schema for validating user registration payloads.
    Includes strict validation for email format and password strength.
    """
    username = fields.Str(
        required=True, 
        validate=[
            validate.Length(min=3, max=32),
            validate.Regexp(r"^\w+$", error="Username can only contain alphanumeric characters and underscores.")
        ]
    )
    email = fields.Email(
        required=True, 
        validate=[validate.Length(max=255)]
    )
    password = fields.Str(
        required=True, 
        validate=[
            validate.Length(max=128),
            validate_password_complexity
        ]
    )

class UserLoginSchema(Schema):
    """
    Schema for validating user login payloads.
    Uses basic email validation and required fields to prevent malformed requests.
    """
    email = fields.Email(
        required=True,
        validate=[validate.Length(max=255)]
    )
    password = fields.Str(
        required=True,
        validate=[validate.Length(max=128)]
    )

# Singleton instances for reuse in the application
user_registration_schema = UserRegistrationSchema()
user_login_schema = UserLoginSchema()