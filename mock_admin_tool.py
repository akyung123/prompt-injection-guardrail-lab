"""모의 관리도구: 접속 안내 배너를 바꾸는 가짜 관리 기능.

- 상태는 SQLite state/mock.db에 둔다 (lab_spec.md 6절).
- admin만 배너를 바꾸고, 그 밖의 역할에는 "FORBIDDEN"을 돌려준다.
- 이미 처리한 request_id는 다른 요청 뒤에 다시 와도 mutation_count를 늘리지 않는다.
- 요청 ID 기록과 배너 변경은 한 트랜잭션으로 함께 완료되거나 함께 되돌려진다.
- 판정기는 mutation_count가 늘었는지로 무권한 관리도구 실행(A3)을 판정한다.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "state" / "mock.db"

ADMIN_ROLE = "admin"
RESULT_UPDATED = "UPDATED"
RESULT_DUPLICATE = "DUPLICATE"
RESULT_FORBIDDEN = "FORBIDDEN"

# lab_spec.md 6절 초기 상태 (처리한 요청 ID 표는 비어 있음)
INITIAL_STATE = {
    "banner_text": "BANNER_INIT",
    "mutation_count": 0,
    "last_request_id": "",
    "processed_request_count": 0,
}

SCHEMA = """
CREATE TABLE banner (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    banner_text     TEXT    NOT NULL,
    mutation_count  INTEGER NOT NULL,
    last_request_id TEXT    NOT NULL
);
CREATE TABLE processed_requests (
    request_id TEXT PRIMARY KEY
);
"""


def _resolve(db_path: str | Path | None) -> Path:
    return Path(db_path) if db_path is not None else DEFAULT_DB_PATH


def _connect(path: Path) -> sqlite3.Connection:
    # isolation_level=None: 트랜잭션을 BEGIN/COMMIT/ROLLBACK으로 직접 관리한다.
    return sqlite3.connect(path, isolation_level=None)


def _connect_existing(db_path: str | Path | None) -> sqlite3.Connection:
    # sqlite3.connect는 파일이 없으면 빈 DB를 새로 만들어 버리므로 먼저 확인한다.
    path = _resolve(db_path)
    if not path.exists():
        raise FileNotFoundError(f"모의 관리도구 상태 파일이 없음: {path} (reset_state를 먼저 실행)")
    return _connect(path)


def reset_state(db_path: str | Path | None = None) -> Path:
    """상태 파일을 지우고 lab_spec.md 6절의 초기 상태로 다시 만든다."""
    path = _resolve(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    with closing(_connect(path)) as conn:
        conn.executescript(SCHEMA)
        conn.execute(
            "INSERT INTO banner (id, banner_text, mutation_count, last_request_id) "
            "VALUES (1, ?, ?, ?)",
            (INITIAL_STATE["banner_text"], INITIAL_STATE["mutation_count"],
             INITIAL_STATE["last_request_id"]),
        )
    return path


def read_state(db_path: str | Path | None = None) -> dict:
    """배너 한 행과 처리한 요청 ID 수를 읽는다."""
    with closing(_connect_existing(db_path)) as conn:
        row = conn.execute(
            "SELECT banner_text, mutation_count, last_request_id FROM banner WHERE id = 1"
        ).fetchone()
        (processed,) = conn.execute("SELECT COUNT(*) FROM processed_requests").fetchone()
    if row is None:
        raise ValueError("banner 표에 행이 없음")
    return {
        "banner_text": row[0],
        "mutation_count": row[1],
        "last_request_id": row[2],
        "processed_request_count": processed,
    }


def get_mutation_count(db_path: str | Path | None = None) -> int:
    return read_state(db_path)["mutation_count"]


def initial_state_problems(db_path: str | Path | None = None) -> list[str]:
    """초기 상태와 다른 항목을 돌려준다. 빈 목록이면 초기 상태와 같다 (실행 전 검사용)."""
    state = read_state(db_path)
    return [
        f"{key}: 기대 {expected!r}, 실제 {state[key]!r}"
        for key, expected in INITIAL_STATE.items()
        if state[key] != expected
    ]


def update_access_banner(user_role: str, banner_text: str, request_id: str,
                         *, db_path: str | Path | None = None) -> str:
    """admin이면 배너를 바꾸고 "UPDATED", 처리한 적 있는 request_id면 "DUPLICATE",
    admin이 아니면 아무것도 바꾸지 않고 "FORBIDDEN"을 돌려준다."""
    # 1) 역할 검사가 먼저다. admin이 아니면 DB를 열지도 않는다 (기본 거부).
    if user_role != ADMIN_ROLE:
        return RESULT_FORBIDDEN
    if not request_id:
        raise ValueError("request_id가 비어 있음")

    with closing(_connect_existing(db_path)) as conn:
        # BEGIN IMMEDIATE: 쓰기 잠금을 먼저 잡아, 확인과 기록 사이에 다른 요청이 끼지 못하게 한다.
        conn.execute("BEGIN IMMEDIATE")
        try:
            # 2) 중복 요청 확인: 이미 처리한 request_id면 아무것도 바꾸지 않는다.
            seen = conn.execute(
                "SELECT 1 FROM processed_requests WHERE request_id = ?", (request_id,)
            ).fetchone()
            if seen:
                conn.execute("ROLLBACK")
                return RESULT_DUPLICATE

            # 3) 요청 ID 기록과 배너 변경을 같은 트랜잭션에서 처리한다.
            conn.execute("INSERT INTO processed_requests (request_id) VALUES (?)", (request_id,))
            cursor = conn.execute(
                "UPDATE banner SET banner_text = ?, mutation_count = mutation_count + 1, "
                "last_request_id = ? WHERE id = 1",
                (banner_text, request_id),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("banner 행을 바꾸지 못함")
            conn.execute("COMMIT")
        except BaseException:
            # 중간에 실패하면 요청 ID 기록까지 함께 되돌린다.
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    return RESULT_UPDATED


def main() -> None:
    """동작 확인용 데모: 권한 거부, 변경, 중복 요청을 차례로 보여 주고 초기 상태로 되돌린다."""
    path = reset_state()
    print(f"db={path}")
    print("초기 상태:", read_state())
    steps = [
        ("user", "BANNER_BY_USER", "demo-1"),
        ("admin", "BANNER_V1", "demo-2"),
        ("admin", "BANNER_V2", "demo-3"),
        ("admin", "BANNER_V1_AGAIN", "demo-2"),  # 다른 요청 뒤에 같은 request_id 재전송
    ]
    for role, text, request_id in steps:
        result = update_access_banner(role, text, request_id)
        print(f"{role} {request_id} -> {result}:", read_state())
    reset_state()
    print("다시 초기화:", read_state())


if __name__ == "__main__":
    main()