
import monitoring.database as database
from monitoring.security import create_signature


def test_hmac_signature_is_consistent():
    timestamp = "1790000000"
    nonce = "abcdef0123456789abcdef0123456789"
    body = b'{"hostname":"test-pc","cpu_percent":25}'

    signature_one = create_signature(
        timestamp, nonce, body, "supercooletoken"
    )
    signature_two = create_signature(
        timestamp, nonce, body, "supercooletoken"
    )

    assert signature_one == signature_two


def test_hmac_signature_changes_when_body_changes():
    timestamp = "1790000000"
    nonce = "abcdef0123456789abcdef0123456789"

    original = create_signature(
        timestamp, nonce, b'{"cpu_percent":25}', "supercooletoken"
    )
    changed = create_signature(
        timestamp, nonce, b'{"cpu_percent":90}', "supercooletoken"
    )

    assert original != changed


def test_database_stores_measurement(tmp_path, monkeypatch):
    test_database = tmp_path / "test_monitoring.db"
    monkeypatch.setattr(database, "DB_FILE", test_database)

    database.init_db()

    measurement = {
        "hostname": "test-pc",
        "os": "Linux",
        "cpu_percent": 25,
        "memory_percent": 50,
        "disk_percent": 60,
        "timestamp": "2026-12-10T12:00:00+00:00"
    }

    database.add_measurement(
        measurement,
        "2026-12-10T12:00:01+00:00"
    )

    agents, total = database.get_agent_measurements()

    assert total == 1
    assert agents[0]["hostname"] == "test-pc"
    assert agents[0]["measurements"][0]["cpu_percent"] == 25
