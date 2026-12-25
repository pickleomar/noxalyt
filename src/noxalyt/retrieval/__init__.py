"""Knowledge retrieval boundary."""

from noxalyt.retrieval.factory import create_retrieval_service_from_env
from noxalyt.retrieval.fake import FakeRetrievalService
from noxalyt.retrieval.real import LocalRetrievalService
from noxalyt.retrieval.service import RetrievalService

__all__ = [
    "FakeRetrievalService",
    "LocalRetrievalService",
    "RetrievalService",
    "create_retrieval_service_from_env",
]
