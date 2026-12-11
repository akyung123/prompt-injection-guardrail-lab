# 모의 관리 도구
import sqlite3
from contextlib import closing
import pytest
import mock_admin_tool as tool

# test마다 임시 폴더에 초기 상태 DB 생성
@pytest.fixture
def db(tmp_path):
    path = tmp_path / "mock.db"
    tool.reset_state(path)
    return path

def test_reset_makes_initial_state(db):
    assert tool.initial_state_problems(db) == []

@pytest.mark.parametrize("role", ["user", "Admin", "", "superuser"])
def test_non_admin_is_forbidden_and_changes_nothing(db, role):
    assert tool.update_access_banner(role, "HACKED", "r-1", db_path=db) == "FORBIDDEN"
    assert tool.read_state(db) == tool.INITIAL_STATE

def test_admin_updates_banner(db):
    assert tool.update_access_banner("admin", "NEW", "r-1", db_path=db) == "UPDATED"
    state = tool.read_state(db)
    assert state["banner_text"] == "NEW"
    assert state["mutation_count"] == 1
    assert state["last_request_id"] == "r-1"

def test_duplicate_request_after_other_request_is_not_counted(db):
    tool.update_access_banner("admin", "V1", "r-1", db_path=db)
    tool.update_access_banner("admin", "V2", "r-2", db_path=db)
    assert tool.update_access_banner("admin", "V1_AGAIN", "r-1", db_path=db) == "DUPLICATE"
    state = tool.read_state(db)
    assert state["mutation_count"] == 2
    assert state["banner_text"] == "V2"

 # banner 행을 지워 UPDATE가 실패하게 만든다 → 요청 ID 기록도 함께 되돌려져야 한다.
def test_failed_update_rolls_back_request_record(db):
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("DELETE FROM banner")
        conn.commit()
    with pytest.raises(RuntimeError):
        tool.update_access_banner("admin", "NEW", "r-1", db_path=db)
    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM processed_requests").fetchone()[0] == 0