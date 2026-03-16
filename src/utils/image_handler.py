import os
import io
import logging
from typing import Optional, Tuple
from PIL import Image, UnidentifiedImageError, ImageOps

# Setup logging
logger = logging.getLogger(__name__)

class ImageHandler:
    """
    Secure utility for image validation, metadata stripping, and resizing.
    """

    def __init__(self):
        # Configuration from environment variables with safe defaults
        self.max_file_size = int(os.getenv("IMG_MAX_FILE_SIZE", 10 * 1024 * 1024))  # Default 10MB
        self.thumb_width = int(os.getenv("IMG_THUMBNAIL_WIDTH", 300))
        self.thumb_height = int(os.getenv("IMG_THUMBNAIL_HEIGHT", 300))
        self.allowed_formats = os.getenv("IMG_ALLOWED_FORMATS", "JPEG,PNG,WEBP").split(",")
        
        # Security: Prevent decompression bomb attacks (DoS)
        # Default 100MP (Pillow's default is ~89MP)
        Image.MAX_IMAGE_PIXELS = int(os.getenv("IMG_MAX_PIXELS", 100000000))

    def validate_and_process(self, image_bytes: bytes) -> Optional[bytes]:
        """
        Validates the image, strips EXIF metadata, and resizes to thumbnail.
        
        Args:
            image_bytes: Raw bytes of the uploaded image.
            
        Returns:
            Processed bytes or None if validation fails.
        """
        if not isinstance(image_bytes, bytes):
            logger.error("Invalid input type: bytes expected.")
            return None

        # 1. Size Validation
        if len(image_bytes) > self.max_file_size:
            logger.error(f"Image rejected: Size exceeds limit of {self.max_file_size} bytes.")
            return None

        try:
            # 2. Integrity Check
            # Open image once to verify integrity
            with Image.open(io.BytesIO(image_bytes)) as img:
                img.verify()

            # 3. Processing
            # Re-open because verify() consumes the stream
            with Image.open(io.BytesIO(image_bytes)) as img:
                format_name = img.format
                if format_name not in self.allowed_formats:
                    logger.error(f"Image rejected: Unsupported format {format_name}.")
                    return None

                # Correct orientation based on EXIF (strips EXIF automatically via ImageOps)
                # Then discard the metadata dict itself
                img = ImageOps.exif_transpose(img)

                # Ensure image is in a web-compatible mode before resizing/saving
                if img.mode in ("RGBA", "P") and format_name == "JPEG":
                    img = img.convert("RGB")

                # 4. Resize to Thumbnail
                target_size = (self.thumb_width, self.thumb_height)
                img.thumbnail(target_size, Image.Resampling.LANCZOS)

                # 5. Strip Metadata and Save
                output_buffer = io.BytesIO()
                
                # Pillow's save() does not include EXIF/IPTC/XMP unless 'exif' 
                # or 'info' params are explicitly passed.
                # 'optimize=True' reduces size without losing quality.
                img.save(
                    output_buffer, 
                    format=format_name, 
                    optimize=True,
                    exif=b"" # Explicitly ensure EXIF is empty
                )
                
                return output_buffer.getvalue()

        except UnidentifiedImageError:
            logger.error("Image rejected: Unidentified or corrupt image format.")
        except (OSError, ValueError) as e:
            logger.error(f"Image processing failed: {str(e)}")
        except Exception as e:
            logger.critical(f"Unexpected error during image handling: {str(e)}")
            
        return None

    @staticmethod
    def get_dimensions(image_bytes: bytes) -> Tuple[int, int]:
        """
        Helper to safely get image dimensions without loading pixel data.
        """
        try:
            with Image.open(io.BytesIO(image_bytes)) as img:
                return img.size
        except Exception:
            return (0, 0)

# Disable Pillow's debug logging by default
logging.getLogger("PIL").setLevel(logging.WARNING)