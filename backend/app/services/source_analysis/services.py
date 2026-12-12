"""Services externes détectables : bases de données, caches, brokers, services cloud."""
import re
from dataclasses import dataclass
from typing import Iterable, Optional

from app.models.analysis import ExternalService, EnvVar


@dataclass(frozen=True)
class Rule:
    name: str
    kind: str
    deps: tuple[str, ...] = ()           # noms de dépendances exacts ou préfixes
    schemes: tuple[str, ...] = ()        # schémas d'URL de connexion
    env_keywords: tuple[str, ...] = ()   # fragments de noms de variables
    image: Optional[str] = None
    provisioning: bool = True


RULES: tuple[Rule, ...] = (
    Rule("PostgreSQL", "database",
         deps=("psycopg2", "psycopg2-binary", "psycopg", "asyncpg", "pg", "pg-promise", "postgres",
               "postgresql", "npgsql", "github.com/lib/pq", "github.com/jackc/pgx"),
         schemes=("postgres://", "postgresql://"), env_keywords=("POSTGRES", "PGHOST", "PG_"),
         image="postgres:16"),
    Rule("MySQL/MariaDB", "database",
         deps=("pymysql", "mysqlclient", "mysql-connector-python", "aiomysql", "mysql", "mysql2",
               "mysql-connector-java", "mariadb-java-client", "mysqlconnector", "pomelo.entityframeworkcore.mysql",
               "github.com/go-sql-driver/mysql"),
         schemes=("mysql://", "mariadb://"), env_keywords=("MYSQL", "MARIADB"), image="mysql:8"),
    Rule("MongoDB", "database",
         deps=("pymongo", "motor", "mongoose", "mongodb", "mongodb.driver", "mongodb-driver-sync",
               "spring-boot-starter-data-mongodb", "go.mongodb.org/mongo-driver"),
         schemes=("mongodb://", "mongodb+srv://"), env_keywords=("MONGO",), image="mongo:7"),
    Rule("Redis", "cache",
         deps=("redis", "aioredis", "ioredis", "jedis", "lettuce-core", "spring-boot-starter-data-redis",
               "stackexchange.redis", "microsoft.extensions.caching.stackexchangeredis", "predis/predis",
               "github.com/go-redis", "github.com/redis/go-redis", "github.com/gomodule/redigo"),
         schemes=("redis://", "rediss://"), env_keywords=("REDIS",), image="redis:7-alpine"),
    Rule("Memcached", "cache", deps=("pymemcache", "python-memcached", "memjs", "memcached"),
         env_keywords=("MEMCACHED",), image="memcached:1.6-alpine"),
    Rule("RabbitMQ", "message broker",
         deps=("pika", "aio-pika", "amqplib", "amqp-connection-manager", "spring-boot-starter-amqp",
               "rabbitmq.client", "github.com/rabbitmq/amqp091-go", "github.com/streadway/amqp"),
         schemes=("amqp://", "amqps://"), env_keywords=("RABBIT", "AMQP"), image="rabbitmq:3-management"),
    Rule("Kafka", "message broker",
         deps=("kafka-python", "confluent-kafka", "aiokafka", "kafkajs", "kafka-clients", "spring-kafka",
               "confluent.kafka", "github.com/segmentio/kafka-go", "github.com/shopify/sarama",
               "github.com/ibm/sarama"),
         env_keywords=("KAFKA", "BOOTSTRAP_SERVERS")),
    Rule("Elasticsearch/OpenSearch", "search engine",
         deps=("elasticsearch", "elasticsearch-dsl", "@elastic/elasticsearch", "opensearch-py",
               "@opensearch-project/opensearch", "github.com/elastic/go-elasticsearch"),
         env_keywords=("ELASTIC", "OPENSEARCH")),
    Rule("SQLite", "embedded database",
         deps=("better-sqlite3", "sqlite3", "microsoft.data.sqlite", "github.com/mattn/go-sqlite3",
               "sqlite-jdbc", "aiosqlite"),
         schemes=("sqlite://", "sqlite:///"), provisioning=False),
    Rule("Google Cloud", "cloud service",
         deps=("google-cloud-", "@google-cloud/", "cloud.google.com/go", "google.cloud.", "google-cloud-spanner",
               "google-cloud-storage"), env_keywords=("GOOGLE_CLOUD", "GCP_", "GOOGLE_APPLICATION"), provisioning=False),
    Rule("AWS", "cloud service",
         deps=("boto3", "botocore", "aws-sdk", "@aws-sdk/", "awssdk", "github.com/aws/aws-sdk-go",
               "software.amazon.awssdk"), env_keywords=("AWS_",), provisioning=False),
    Rule("Azure", "cloud service", deps=("azure-", "@azure/", "azure.", "com.azure"), env_keywords=("AZURE_",), provisioning=False),
)

_GENERIC_DB_ENV = re.compile(r"^(DATABASE_URL|DB_(HOST|URL|NAME|USER)|SQL_?(HOST|URL))$", re.I)
_SQLITE_IMPORT = re.compile(r"^\s*import\s+sqlite3\b", re.MULTILINE)
_MAX_EVIDENCE = 4


def _dep_match(dep: str, rule: Rule) -> bool:
    return any(dep == d or (d.endswith(("-", "/", ".")) and dep.startswith(d)) or dep.startswith(d + "/")
               for d in rule.deps)


def detect_services(
    dependencies: Iterable[str],
    env_vars: Iterable[EnvVar],
    texts: Iterable[tuple[str, str]],
) -> list[ExternalService]:
    """Combine dépendances (confiance haute), URL de connexion (moyenne) et noms de variables (basse)."""
    found: dict[str, ExternalService] = {}
    order = {"low": 0, "medium": 1, "high": 2}

    def add(rule: Rule, evidence: str, confidence: str) -> None:
        current = found.get(rule.name)
        if current is None:
            found[rule.name] = ExternalService(
                name=rule.name, kind=rule.kind, confidence=confidence, evidence=[evidence],
                suggested_image=rule.image, needs_provisioning=rule.provisioning,
            )
            return
        if evidence not in current.evidence and len(current.evidence) < _MAX_EVIDENCE:
            current.evidence.append(evidence)
        if order[confidence] > order[current.confidence]:
            current.confidence = confidence

    deps = [d.lower() for d in dependencies]
    for rule in RULES:
        for dep in deps:
            if _dep_match(dep, rule):
                add(rule, f"dependency {dep}", "high")
                break

    for path, text in texts:
        for rule in RULES:
            for scheme in rule.schemes:
                if scheme in text:
                    add(rule, f"connection URL scheme '{scheme}' in {path}", "medium")
                    break
        if _SQLITE_IMPORT.search(text):
            add(next(r for r in RULES if r.name == "SQLite"), f"import sqlite3 in {path}", "high")

    for var in env_vars:
        upper = var.name.upper()
        for rule in RULES:
            if any(k in upper for k in rule.env_keywords):
                add(rule, f"environment variable {var.name}", "low")
                break
        else:
            if _GENERIC_DB_ENV.match(var.name) and not any(s.kind == "database" for s in found.values()):
                found.setdefault("Database (type unknown)", ExternalService(
                    name="Database (type unknown)", kind="database", confidence="low",
                    evidence=[f"environment variable {var.name}"],
                ))
    return sorted(found.values(), key=lambda s: (-order[s.confidence], s.name))


def merge_services(groups: Iterable[Iterable[ExternalService]]) -> list[ExternalService]:
    merged: dict[str, ExternalService] = {}
    order = {"low": 0, "medium": 1, "high": 2}
    for group in groups:
        for service in group:
            current = merged.get(service.name)
            if current is None:
                merged[service.name] = service.model_copy(deep=True)
            else:
                for ev in service.evidence:
                    if ev not in current.evidence and len(current.evidence) < _MAX_EVIDENCE:
                        current.evidence.append(ev)
                if order[service.confidence] > order[current.confidence]:
                    current.confidence = service.confidence
    return sorted(merged.values(), key=lambda s: (-order[s.confidence], s.name))
