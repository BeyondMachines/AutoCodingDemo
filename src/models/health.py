from pydantic import BaseModel, Field


class HealthCheckResponse(BaseModel):
    """
    Standardized Data Transfer Object for service health check responses.
    """
    status: str = Field(
        default="ok",
        description="The current operational status of the service.",
        example="ok"
    )
    version: str = Field(
        ...,
        description="The current version of the application in semantic versioning format.",
        example="1.0.0"
    )
    uptime: float = Field(
        ...,
        description="The total time in seconds the service has been running since the last start.",
        example=3600.5,
        ge=0
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "status": "ok",
                "version": "1.2.3",
                "uptime": 86400.0
            }
        }
    }