"""A bastion whose clock and the state database's differ: it commits nothing, and while it
is ahead it looks at no router."""
import time

import pytest

from holddown import policy as pol
from holddown import proxy
from holddown import state as st


class Database:
    """A state database this machine's clock is `ahead` of by so many seconds."""
    def __init__(self, ahead):
        self.ahead, self.asked = ahead, 0

    def clock(self):
        self.asked += 1
        return self.ahead


@pytest.fixture
def clock(monkeypatch):
    def differ(ahead):
        database = Database(ahead)
        monkeypatch.setattr(st, "shared", lambda: database)
        monkeypatch.setattr(st, "_clock", None)
        return database
    return differ


def ran_out():
    return st.Session(pending={"edge1": st.Pending("abc12345", time.time() - 600)})


def test_clocks_that_agree_within_seconds_are_no_matter(clock):
    clock(3)
    assert st.clock_off() == 0
    clock(-4.9)
    assert st.clock_off() == 0
    assert ran_out().due() == ["edge1"]
    allowed = pol.Verdict("allow", "allowlisted-change", change_hash="abc")
    assert proxy.clock_checked(allowed) is allowed


def test_with_the_state_in_files_there_is_no_other_clock(monkeypatch):
    monkeypatch.setattr(st, "_clock", None)
    assert st.shared() is None and st.clock_off(fresh=True) == 0
    assert ran_out().due() == ["edge1"]


@pytest.mark.parametrize("ahead", [15, -15])
def test_nothing_is_committed_while_the_clocks_differ(clock, ahead):
    clock(ahead)
    asked = pol.Verdict("ask", "needs-approval", change_hash="abc", findings=("routing",),
                        change_set="def")
    verdict = proxy.clock_checked(asked)
    assert (verdict.decision, verdict.rule) == ("deny", "clock-differs")
    assert (verdict.change_hash, verdict.findings, verdict.change_set) == \
        ("abc", ("routing",), "def")
    assert f"15 seconds {'ahead of' if ahead > 0 else 'behind'}" in verdict.reason


def test_a_bastion_that_is_ahead_looks_at_no_router(clock):
    clock(15)
    session = ran_out()
    assert session.due() == [] and session.expire() == {} and "edge1" in session.pending


def test_a_bastion_that_is_behind_looks_late_and_still_looks(clock):
    clock(-15)
    assert ran_out().due() == ["edge1"]


def test_one_reading_serves_the_calls_of_half_a_minute_and_a_commit_takes_its_own(clock):
    database = clock(0)
    for _ in range(5):
        st.clock_off()
    assert database.asked == 1
    database.ahead = 20
    assert st.clock_off() == 0 and st.clock_off(fresh=True) == 20
    assert database.asked == 2 and st.clock_off() == 20
