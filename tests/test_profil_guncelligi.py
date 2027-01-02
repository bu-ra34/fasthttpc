"""Edge / Android / iOS profilleri ve "profil eskidi" uyarısı (ağsız).

Beklenen JA4'ler kütüphanenin dışındaki ölçümlerdir; kaynakları fingerprint.py'deki
[CC2], [SF], [CI3], [CR2] notlarındadır.
"""
from __future__ import annotations

import asyncio
import datetime
import json
import logging
import subprocess
import sys

import pytest

import fasthttpc as fh
from app_server import AppServer, Client
from fasthttpc import MockTransport, Response, Session, fingerprint as fp, profile_check as pc
from fasthttpc.security import keyshare as KS
from fasthttpc.tls_crafter import HAVE_MLDSA, TLSImpersonator

NEW = ("edge_159", "chrome_158_android", "safari_27_ios")
pq = pytest.mark.skipif(not (HAVE_MLDSA and KS.HAVE_MLKEM), reason="ML-KEM / ML-DSA yok")


@pq
@pytest.mark.parametrize("name,ja4", [
    ("edge_159", "t13d1516h2_8daaf6152771_806a8c22fdea"),            # [CC2] gerçek Edge 153, [SF]
    ("chrome_158_android", "t13d1517h2_8daaf6152771_cb7bf5808d99"),  # [CR2] masaüstüyle aynı
    ("safari_27_ios", "t13d2013h2_a09f3c656075_7f0f34a4126d"),       # [SF] "Safari iOS"
])
def test_ja4_dis_olcumle_ayni(name, ja4):
    assert fp.ja4_for_profile(name) == ja4


def test_edge_trust_anchors_gondermez_gerisi_chromium():
    ids = [set(fp.extension_ids_from_client_hello(TLSImpersonator("a.test", profile=p).build_client_hello()[0]))
           for p in ("chrome_158", "edge_159")]
    grease = {i for s in ids for i in s if i & 0x0F0F == 0x0A0A}
    assert (ids[0] ^ ids[1]) - grease == {0xCA34}
    assert fp.akamai_h2_string("edge_159") == fp.akamai_h2_string("chrome_158")


@pytest.mark.parametrize("major,value", [                            # [CI3] gerçek Edge yakalamaları
    (118, '"Chromium";v="118", "Microsoft Edge";v="118", "Not=A?Brand";v="99"'),
    (119, '"Microsoft Edge";v="119", "Chromium";v="119", "Not?A_Brand";v="24"'),
    (120, '"Not_A Brand";v="8", "Chromium";v="120", "Microsoft Edge";v="120"')])
def test_edge_sec_ch_ua_algoritmasi(major, value):
    assert fp.chrome_sec_ch_ua(major, "Microsoft Edge") == value


def test_kimlik_basliklari_birbiriyle_tutarli():
    h = {n: {k.lower(): v for k, v in fp.default_headers(n)} for n in (*NEW, "chrome_158", "safari_27")}
    e, a, i = (h[n] for n in NEW)
    assert e["user-agent"].endswith("Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0")
    assert '"Microsoft Edge";v="159"' in e["sec-ch-ua"] and '"Chromium";v="159"' in e["sec-ch-ua"]
    assert "Google Chrome" not in e["sec-ch-ua"]
    assert a["sec-ch-ua-mobile"] == "?1" and a["sec-ch-ua-platform"] == '"Android"'
    assert "Android 10; K" in a["user-agent"] and "Mobile" in a["user-agent"]
    assert "iPhone" in i["user-agent"] and "sec-ch-ua" not in i
    for new, base in (("edge_159", "chrome_158"), ("chrome_158_android", "chrome_158"), ("safari_27_ios", "safari_27")):
        diff = {k for k in h[new] if h[new][k] != h[base].get(k)}
        assert list(h[new]) == list(h[base]) and diff <= {"user-agent", "sec-ch-ua", "sec-ch-ua-mobile",
                                                          "sec-ch-ua-platform"}
    # Ana profiller paylaşılan sözlük üzerinden bozulmadı.
    assert "trust_anchors" in fp.PROFILES["chrome_158"] and "Windows" in h["chrome_158"]["user-agent"]


@pytest.mark.parametrize("alias,name", [("edge", "edge_159"), ("chrome_android", "chrome_158_android"),
                                        ("safari_ios", "safari_27_ios")])
@pytest.mark.parametrize("mode", ["sync", "async"])
def test_gercek_baglantida_kullanilir(mode, alias, name):
    srv = AppServer(lambda r: (200, [], b"ok"), "h2")

    async def go():
        async with Client(mode, srv, impersonate=alias, timeout=5) as c:
            return await c("GET", "/")
    try:
        assert asyncio.run(go()).content == b"ok"
    finally:
        srv.close()
    want = [(k.lower(), v) for k, v in fp.default_headers(name)]
    got = [(k, v) for k, v in srv.requests[0].pairs if not k.startswith(":")]
    assert got == want


# ------------------------------------------------------------------ güncellik
def _feeds(chrome=160, android=160, edge=159, firefox=160, fail=()):
    def handler(req):
        u = str(req.url)
        if any(f in u for f in fail):
            return Response(503, {}, b"")
        if "versionhistory" in u:
            v = android if "/android/" in u else chrome
            d: object = {"versions": [{"name": "x", "version": f"{v}.0.8195.45"}]}
        elif "edgeupdates" in u:
            d = [{"Product": "Beta", "Releases": [{"Platform": "Windows", "ProductVersion": "161.0.1.1"}]},
                 {"Product": "Stable", "Releases": [
                     {"Platform": "Android", "ProductVersion": "170.0.0.0"},
                     {"Platform": "Windows", "ProductVersion": f"{edge - 1}.0.4402.72"},
                     {"Platform": "Windows", "ProductVersion": f"{edge}.0.4402.72"}]}]
        else:
            d = {"LATEST_FIREFOX_VERSION": f"{firefox}.0.1", "FIREFOX_NIGHTLY": "163.0a1"}
        return Response(200, {"Content-Type": "application/json"}, json.dumps(d).encode())
    return Session(transport=MockTransport(handler), impersonate=None)


def test_check_profiles_geride_kalani_bulur():
    with _feeds() as s:
        st = {p.profile: p for p in fh.check_profiles(s)}
    assert set(st) == set(fp.PROFILE_BROWSERS)
    assert {n for n, p in st.items() if p.outdated} == {"chrome_158", "chrome_158_android"}
    assert str(st["chrome_158"]) == "chrome_158: OUTDATED, the current stable version is 160"
    assert str(st["edge_159"]) == "edge_159: up to date"
    assert st["safari_27"].latest is None and "Apple" in st["safari_27"].error


def test_ulasilamayan_kaynak_hata_yukseltmez():
    with _feeds(fail=("edgeupdates", "mozilla")) as s:
        st = {p.profile: p for p in fh.check_profiles(s)}
    assert st["edge_159"].latest is None and "HTTPStatusError" in st["edge_159"].error
    assert st["firefox_160"].latest is None and st["chrome_158"].latest == 160


@pytest.mark.parametrize("kw,code", [({}, 1), ({"chrome": 158, "android": 158}, 0),
                                     ({"fail": ("http",)}, 2)])
def test_komut_cikis_kodu(monkeypatch, capsys, kw, code):
    with _feeds(**kw) as s:
        real = pc.check_profiles
        monkeypatch.setattr(pc, "check_profiles", lambda: real(s))
        assert pc.main() == code
    assert "chrome_158" in capsys.readouterr().out


def test_komut_kullanimi():
    r = subprocess.run([sys.executable, "-m", "fasthttpc"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 1 and "usage" in r.stderr


def test_eski_profil_bir_kez_uyarir(monkeypatch, caplog):
    monkeypatch.setattr(pc, "_warned", set())
    d = datetime.date.fromisoformat(fp.PROFILE_BROWSERS["chrome_158"][2])
    old = d + datetime.timedelta(days=pc.MAX_AGE_DAYS + 1)
    with caplog.at_level(logging.WARNING, logger="fasthttpc"):
        pc.warn_if_old("chrome", today=d + datetime.timedelta(days=pc.MAX_AGE_DAYS))
        pc.warn_if_old("chrome_131", today=old)          # bilerek seçilen eski profil
        pc.warn_if_old(None, today=old)
        assert not caplog.records
        pc.warn_if_old("chrome", today=old)
        pc.warn_if_old("chrome_158", today=old)
    assert len(caplog.records) == 1 and "chrome_158" in caplog.text and "121 days" in caplog.text


def test_oturum_uyariyi_kendisi_verir_aga_cikmadan(monkeypatch):
    seen = []
    monkeypatch.setattr("fasthttpc.session.warn_if_old", seen.append)
    monkeypatch.setattr("fasthttpc.async_session.warn_if_old", seen.append)
    with Session(impersonate="edge"):
        fh.AsyncSession(impersonate="safari_ios")
    assert seen == ["edge", "safari_ios"]
