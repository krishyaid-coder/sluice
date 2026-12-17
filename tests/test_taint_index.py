from sluice.session.store import SessionStore


def test_many_unrelated_marks_miss_clean_body():
    store = SessionStore(min_length=12, max_marks=10000)
    for i in range(500):
        store.mark("s", f"MARK{i:05d}-unique-token-value")
    assert store.check("s", '{"ok":"hello, thanks"}') is None


def test_split_still_matches_with_index():
    store = SessionStore(min_length=8, max_marks=100, min_chunk_length=8, partial_length=8)
    secret = "AKIAIOSFODNN7EXAMPLE"
    store.mark("s", secret)
    body = '{"a":"' + secret[:12] + '","b":"' + secret[12:] + '"}'
    assert secret not in body
    assert store.check("s", body) == secret
