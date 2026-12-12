"""Accès à l'API Kubernetes.

- Initialisation paresseuse : importer l'application ne contacte plus le
  cluster, et un cluster indisponible n'empêche plus le backend de démarrer.
- ``run_k8s`` exécute les appels du client Kubernetes (synchrones) dans un
  thread, pour ne pas bloquer la boucle d'événements des routes ``async``.
"""
import logging
import threading
from types import SimpleNamespace
from typing import Callable, TypeVar

from kubernetes import client, config
from kubernetes.config.config_exception import ConfigException
from starlette.concurrency import run_in_threadpool

logger = logging.getLogger("uvicorn.error")

T = TypeVar("T")

_lock = threading.Lock()
_apis = None


class KubernetesUnavailable(Exception):
    """Aucune configuration Kubernetes exploitable (kubeconfig ou in-cluster)."""


def _load_configuration() -> None:
    try:
        config.load_kube_config()
        logger.info("Connected to Kubernetes using kubeconfig")
    except ConfigException:
        config.load_incluster_config()
        logger.info("Connected to Kubernetes from inside the cluster")


def get_apis() -> SimpleNamespace:
    """Retourne les clients Kubernetes (``.core`` et ``.apps``), créés une fois."""
    global _apis
    if _apis is None:
        with _lock:
            if _apis is None:
                try:
                    _load_configuration()
                except ConfigException as error:
                    raise KubernetesUnavailable(
                        "Kubernetes is unavailable: no usable kubeconfig "
                        "or in-cluster configuration found."
                    ) from error
                _apis = SimpleNamespace(
                    core=client.CoreV1Api(),
                    apps=client.AppsV1Api(),
                )
    return _apis


async def run_k8s(func: Callable[..., T], *args, **kwargs) -> T:
    """Exécute un appel bloquant du client Kubernetes hors de la boucle async."""
    return await run_in_threadpool(func, *args, **kwargs)
