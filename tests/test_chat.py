from app import chat
from app.config import settings


def _off(monkeypatch):
    monkeypatch.setattr(type(settings), "llm_enabled", property(lambda self: False))


def test_faq_money_lost(monkeypatch):
    _off(monkeypatch)
    r = chat.reply([{"role": "user", "content": "I lost money"}])
    assert "1930" in r["reply"] and r["source"] == "builtin"


def test_scam_message_flagged_and_language(monkeypatch):
    _off(monkeypatch)
    r = chat.reply([{"role": "user", "content": "Dear customer your SBI account blocked. Update KYC http://sbi-kyc-update.xyz/login"}])
    assert r["verdict"] == "scam" and "SCAM" in r["reply"]
    assert chat.reply([{"role": "user", "content": "ओटीपी क्या है"}])["lang"] == "hi"


def test_off_topic_gets_default(monkeypatch):
    _off(monkeypatch)
    assert "1930" in chat.reply([{"role": "user", "content": "hello"}])["reply"]


def test_stream_falls_back_and_scrub(monkeypatch):
    _off(monkeypatch)
    assert "1930" in "".join(chat.stream([{"role": "user", "content": "I lost money"}]))
    t = chat._scrub("call 9876543210 or pay me@okbank, otp 482913")
    assert "9876543210" not in t and "me@okbank" not in t and "482913" not in t
