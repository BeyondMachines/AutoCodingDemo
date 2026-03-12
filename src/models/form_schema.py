import os
from typing import List, Optional
from pydantic import BaseModel, HttpUrl, Field, ConfigDict, field_validator

# Configuration loaded from environment variables to maintain security and portability
# Debug mode is explicitly disabled by default for production safety
DEBUG = os.getenv("APP_DEBUG", "False").lower() == "true"
ENVIRONMENT = os.getenv("APP_ENV", "production")

class URLObject(BaseModel):
    """
    Schema for a URL object including validation constraints and descriptive metadata.
    """
    model_config = ConfigDict(
        strip_whitespace=True,
        validate_assignment=True,
        frozen=True,
        extra='forbid'
    )

    url: HttpUrl = Field(
        ..., 
        description="A validated, secure HTTP or HTTPS URL"
    )
    label: str = Field(
        ..., 
        min_length=1, 
        max_length=128, 
        description="A human-readable label or display text for the URL"
    )
    is_external: bool = Field(
        default=True,
        description="Indicates if the link points to an external domain"
    )
    rel_attribute: str = Field(
        default="noopener noreferrer",
        description="HTML rel attribute for security (e.g., for target='_blank')"
    )

class RichContent(BaseModel):
    """
    Schema for raw rich text content supporting specific formats like Markdown and HTML.
    """
    model_config = ConfigDict(
        strip_whitespace=True,
        validate_assignment=True,
        extra='forbid'
    )

    raw_data: str = Field(
        ..., 
        min_length=1, 
        max_length=1048576,  # 1MB limit to prevent memory exhaustion attacks
        description="The raw Markdown or HTML content string"
    )
    content_type: str = Field(
        ..., 
        pattern="^(text/markdown|text/html)$",
        description="The MIME type or format identifier for the rich content"
    )

class FormSchema(BaseModel):
    """
    Primary schema for rich content forms containing body text and a collection of URLs.
    Includes comprehensive input validation to prevent common injection vectors.
    """
    model_config = ConfigDict(
        strip_whitespace=True,
        validate_assignment=True,
        extra='forbid'
    )

    title: str = Field(
        ..., 
        min_length=1, 
        max_length=255, 
        description="The display title for the content record"
    )
    rich_body: RichContent = Field(
        ..., 
        description="The structured rich text body object"
    )
    resource_links: List[URLObject] = Field(
        default_factory=list,
        max_length=50,
        description="A collection of validated URL objects with associated metadata"
    )

    @field_validator('title')
    @classmethod
    def sanitize_title(cls, v: str) -> str:
        """
        Additional validation to prevent basic script injection in text fields.
        """
        forbidden_patterns = ["<script", "javascript:", "onload="]
        if any(pattern in v.lower() for pattern in forbidden_patterns):
            raise ValueError("Title contains prohibited characters or patterns.")
        return v.strip()

    @field_validator('resource_links')
    @classmethod
    def check_unique_urls(cls, v: List[URLObject]) -> List[URLObject]:
        """
        Ensures that the collection does not contain duplicate URLs.
        """
        urls = [str(item.url) for item in v]
        if len(urls) != len(set(urls)):
            raise ValueError("Duplicate URLs are not permitted in the collection.")
        return v

# Security Note: Password fields should never be stored as raw text in schemas.
# When implementing User models, use a dedicated field for the hash (e.g., password_hash)
# and utilize a strong hashing algorithm like bcrypt or argon2.
# Example: hashed_password = Field(..., description="Bcrypt hash of the user password")