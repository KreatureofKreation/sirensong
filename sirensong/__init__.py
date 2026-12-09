"""SirenSong: anti-AI-agent defense middleware (deception + detection + cost)."""
from .middleware import SirenSong
from .scoring import Config

__all__ = ["SirenSong", "Config"]
