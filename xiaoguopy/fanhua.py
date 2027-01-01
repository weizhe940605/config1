# -*- coding: utf-8 -*-
"""繁花剧场（com.dzhong.fhjc / 2.28.1）小果影视 + TVBox 双壳 py 源。

协议要点（由 fh.apk 逆向并 unicorn 仿真验证）：
  POST https://flowerapi.kydca.cn/app-video-portal/portal/client/<cmd>
  header datas = hex(AES-128-CBC(公共参数 JSON))
         st    = l1t5u51n1wk1yfor1ncrypt
         st1   = libdzst.so native ns 签名，payload = 公共参数明文 + 业务参数明文
  body   = hex(AES-128-CBC(业务参数 JSON))
  AES key = di@$z^o$#f@$^u@j   iv = dzf@$^u@juc^@$#$
  响应 {"code":0,"data":"<hex AES>"} -> AES 解密得业务 JSON。

主链路只用标准库，无第三方依赖，兼容小果 PY 沙箱与 TVBox / FongMi。
"""

import gzip
import json
import random
import re
import string
import time
import urllib.parse
import urllib.request
import uuid
import zlib

try:
    from base.spider import Spider as BaseSpider
except Exception:
    class BaseSpider(object):
        pass

try:
    import requests
except Exception:
    requests = None

# ── 站点常量 ──────────────────────────────────────────────────────────

NAME = "繁花剧场"
UA = "okhttp/4.12.0"
BASE = "https://flowerapi.kydca.cn/app-video-portal/portal/client"
DOMAINS = [
    "https://flowerapi.kydca.cn",
    "https://flowerapi.kydcb.cn",
    "https://flowerapi.kydbg.cn",
]
PATH = "/app-video-portal/portal/client"
VERSION = "2.28.1"
PNAME = "com.dzhong.fhjc"
CHANNEL = "OFHAZ1000007"
ST = "l1t5u51n1wk1yfor1ncrypt"
AES_KEY = b"di@$z^o$#f@$^u@j"
AES_IV = b"dzf@$^u@juc^@$#$"

# libdzst.so 内硬编码的签名盐摘要（0xd10），已用 unicorn 完整仿真校验。
SIGN_KEY = b"MySuperSecretSalt_DoNotLeak|com.dzhong.fhjc|ed686d3d33172b55153502de3fb1f015642bde0d74a3a77605fd13c6f6ee80b2|"

_T = [t.encode() for t in [
    "kL3mN4oP5qR6sT7uV8wX9yZ0aB1cD2eF-GHIJ_KMOQSUWYbdfhjlnprtvxzACEgi@[\\]^:;<=>?",
    "7uV8wX9yZ0aB1cD2eF-GHIJ_KMOQSUWYbdfhjlnprtvxzACEgikL3mN4oP5qR6sT^:;<=>?@[\\]",
    "bdfhjlnprtvxzACEgikL3mN4oP5qR6sT7uV8wX9yZ0aB1cD2eF-GHIJ_KMOQSUWY<=>?@[\\]^:;",
    "1cD2eF-GHIJ_KMOQSUWYbdfhjlnprtvxzACEgikL3mN4oP5qR6sT7uV8wX9yZ0aB;:^]\\[@?>=<",
    "MOQSUWYbdfhjlnprtvxzACEgikL3mN4oP5qR6sT7uV8wX9yZ0aB1cD2eF-GHIJ_K[\\]^:;<=>?@",
    "R6sT7uV8wX9yZ0aB1cD2eF-GHIJ_KMOQSUWYbdfhjlnprtvxzACEgikL3mN4oP5q?@[\\]^:;<=>",
    "eF-GHIJ_KMOQSUWYbdfhjlnprtvxzACEgikL3mN4oP5qR6sT7uV8wX9yZ0aB1cD2=>?@[\\]^:;<",
    r"xzACEgikL3mN4oP5qR6sT7uV8wX9yZ0aB1cD2eF-GHIJ_KMOQSUWYbdfhjlnprtv]\[@?>=<;:^",
    "yZ0aB1cD2eF-GHIJ_KMOQSUWYbdfhjlnprtvxzACEgikL3mN4oP5qR6sT7uV8wX9>?@[\\]^:;<=",
    "lnprtvxzACEgikL3mN4oP5qR6sT7uV8wX9yZ0aB1cD2eF-GHIJ_KMOQSUWYbdfhj\\^][:;@?>=<",
]]
_MASK = (1 << 64) - 1

# 分类：真实频道来自 1127.channelList，此处为离线兜底
CATEGORIES = [
    {"type_id": "1#75", "type_name": "精选"},
    {"type_id": "1#76", "type_name": "新剧"},
    {"type_id": "1#77", "type_name": "排行榜"},
    {"type_id": "1#80", "type_name": "热播"},
    {"type_id": "1#79", "type_name": "会员专区"},
]

PAGE_TIMEOUT = 12
PLAY_TIMEOUT = 12
TTL_CAT = 900
TTL_DETAIL = 1800
TTL_SEARCH = 600
TTL_PLAY = 900
CACHE_MAX = 200

_HEADERS = {"User-Agent": UA, "Accept": "application/json"}
_CACHE = {}


def _code_ok(res):
    """服务端 code 可能是 int 0 或字符串 '0'，统一按字符串比较。"""
    return str((res or {}).get("code")) == "0"

# ── 纯标准库 AES-128-CBC ──────────────────────────────────────────────

_SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


def _xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def _expand_key(key):
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for r in range(10):
        t = words[-1][:]
        t = [_SBOX[t[1]], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        t[0] ^= _RCON[r]
        words.append([words[-4][j] ^ t[j] for j in range(4)])
        for k in range(1, 4):
            words.append([words[-4][j] ^ words[-1][j] for j in range(4)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(11)]


def _add_round_key(state, rk):
    return [state[i] ^ rk[i] for i in range(16)]


def _sub_bytes(state, box):
    return [box[b] for b in state]


def _shift_rows(state, inverse=False):
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            src = (r - c) % 4 if inverse else (r + c) % 4
            out[r * 4 + c] = state[src * 4 + c]
    return out


def _mix_columns(state, inverse=False):
    out = [0] * 16
    for c in range(4):
        a = state[c * 4:c * 4 + 4]
        if inverse:
            out[c * 4 + 0] = _gf_mul(a[0], 14) ^ _gf_mul(a[1], 11) ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9)
            out[c * 4 + 1] = _gf_mul(a[0], 9) ^ _gf_mul(a[1], 14) ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13)
            out[c * 4 + 2] = _gf_mul(a[0], 13) ^ _gf_mul(a[1], 9) ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11)
            out[c * 4 + 3] = _gf_mul(a[0], 11) ^ _gf_mul(a[1], 13) ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14)
        else:
            out[c * 4 + 0] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
            out[c * 4 + 1] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
            out[c * 4 + 2] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
            out[c * 4 + 3] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)
    return out


def _gf_mul(a, b):
    res = 0
    for _ in range(4):
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


def _aes_block(block, rks, encrypt):
    if encrypt:
        st = _add_round_key(list(block), rks[0])
        for r in range(1, 10):
            st = _mix_columns(_shift_rows(_sub_bytes(st, _SBOX)))
            st = _add_round_key(st, rks[r])
        return _add_round_key(_shift_rows(_sub_bytes(st, _SBOX)), rks[10])
    st = _add_round_key(list(block), rks[10])
    for r in range(9, 0, -1):
        st = _shift_rows(st, True)
        st = _sub_bytes(st, _INV_SBOX)
        st = _add_round_key(st, rks[r])
        st = _mix_columns(st, True)
    st = _shift_rows(st, True)
    st = _sub_bytes(st, _INV_SBOX)
    return _add_round_key(st, rks[0])


_RK_ENC = _expand_key(AES_KEY)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def aes_encrypt_hex(text):
    if isinstance(text, str):
        text = text.encode("utf-8")
    pad = 16 - len(text) % 16
    data = text + bytes([pad]) * pad
    prev = AES_IV
    out = bytearray()
    for i in range(0, len(data), 16):
        enc = _aes_block(_xor(data[i:i + 16], prev), _RK_ENC, True)
        out.extend(enc)
        prev = enc
    return bytes(out).hex()


def aes_decrypt_text(hexstr):
    raw = bytes.fromhex(hexstr)
    prev = AES_IV
    out = bytearray()
    for i in range(0, len(raw), 16):
        blk = raw[i:i + 16]
        if len(blk) < 16:
            break
        dec = _aes_block(blk, _RK_ENC, False)
        out.extend(_xor(dec, prev))
        prev = blk
    if not out:
        return ""
    pad = out[-1]
    if 1 <= pad <= 16 and out[-pad:] == bytes([pad]) * pad:
        out = out[:-pad]
    return out.decode("utf-8", "ignore")


# ── libdzst.so native st1 签名复现 ────────────────────────────────────

def _djb2(h, data, tab):
    for c in data:
        v = tab[c - 0x30] if 0x30 <= c <= 0x7a else c
        h = (h * 33 + v) & _MASK
    return h


def _b64(tab, data):
    out = []
    for i in range(0, len(data), 3):
        g = data[i:i + 3]
        g = g + b"\0" * (3 - len(g))
        n = (g[0] << 16) | (g[1] << 8) | g[2]
        out.extend([tab[n >> 18], tab[(n >> 12) & 63], tab[(n >> 6) & 63], tab[n & 63]])
    return bytes(out).decode("ascii")


_SIGN_PRE = _b64(_T[0], b"native_sign_")


def native_sign(payload):
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    h = _djb2(5381, payload, _T[0])
    tab = _T[(h & 0xff) % 10]
    h2 = _djb2(h, SIGN_KEY, tab)
    b = bytes([0, 1, (h2 >> 56) & 255, (h2 >> 48) & 255,
               (h2 >> 40) & 255, (h2 >> 32) & 255])
    return _SIGN_PRE + _b64(tab, b)


# ── 通用网络与缓存 ────────────────────────────────────────────────────

def cache_get(key):
    row = _CACHE.get(key)
    if not row:
        return None
    expire, value = row
    if time.time() > expire:
        _CACHE.pop(key, None)
        return None
    return value


def cache_put(key, value, ttl):
    if len(_CACHE) >= CACHE_MAX:
        for old in sorted(_CACHE, key=lambda k: _CACHE[k][0])[:CACHE_MAX // 4]:
            _CACHE.pop(old, None)
    _CACHE[key] = (time.time() + ttl, value)


def post_bytes(url, body, headers, timeout=PAGE_TIMEOUT):
    merged = dict(_HEADERS)
    merged.update(headers or {})
    try:
        if requests is not None:
            resp = requests.post(url, data=body, headers=merged, timeout=timeout)
            return resp.content if resp.status_code == 200 else b"", resp.headers
        req = urllib.request.Request(url, data=body, headers=merged, method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            hdrs = resp.headers
        enc = (hdrs.get("Content-Encoding") or "").lower()
        if "gzip" in enc:
            raw = gzip.decompress(raw)
        elif "deflate" in enc:
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                raw = zlib.decompress(raw, -zlib.MAX_WBITS)
        return raw, hdrs
    except Exception:
        return b"", {}


def get_bytes(url, headers=None, timeout=PLAY_TIMEOUT, limit=0):
    merged = dict(_HEADERS)
    if headers:
        merged.update(headers)
    if not limit:
        merged.setdefault("Accept-Encoding", "gzip, deflate")
    try:
        if requests is not None:
            resp = requests.get(url, headers=merged, timeout=timeout, stream=bool(limit))
            if resp.status_code != 200:
                return b""
            if limit:
                out = b""
                for chunk in resp.iter_content(8192):
                    out += chunk
                    if len(out) >= limit:
                        break
                try:
                    resp.close()
                except Exception:
                    pass
                return out[:limit]
            return resp.content
        req = urllib.request.Request(url, headers=merged)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(limit) if limit else resp.read()
            enc = (resp.headers.get("Content-Encoding") or "").lower()
        if not limit:
            if "gzip" in enc:
                raw = gzip.decompress(raw)
            elif "deflate" in enc:
                try:
                    raw = zlib.decompress(raw)
                except zlib.error:
                    raw = zlib.decompress(raw, -zlib.MAX_WBITS)
        return raw
    except Exception:
        return b""


# ── 协议客户端 ────────────────────────────────────────────────────────

class _Api(object):
    def __init__(self, host=None):
        self.domain_index = 0
        if host and host.startswith("http"):
            self.host = host.rstrip("/")
        else:
            self.host = DOMAINS[0]
        self.utdid = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(16))
        # 真实格式：A + yyyyMMddHHmmssSSS + 6 位随机大写字母/数字（DeviceInfoUtil.a.v）
        # 服务端强校验该格式，格式不对会导致所有业务接口返回 3407
        self.utdid_tmp = ("A" + time.strftime("%Y%m%d%H%M%S", time.localtime())
                          + "%03d" % (int(time.time() * 1000) % 1000)
                          + "".join(random.choice(string.ascii_uppercase + string.digits) for _ in range(6)))
        self.user_id = ""
        self.token = ""
        self.channel = CHANNEL
        self.session1 = ""
        self.session2 = ""
        self.oaid = ""
        self.install_time = 1798779492000
        self.time_offset = 0
        self.inited = False
        self.last_code = None

    def set_host(self, host):
        host = str(host or "").strip().rstrip("/")
        if host.startswith("http"):
            self.host = host

    def common(self):
        # 严格按 BaseDataRequest.Ds() 的 LinkedHashMap 顺序（st1 依赖明文顺序）
        return {
            "version": VERSION,
            "pname": PNAME,
            "channelCode": self.channel,
            "utdidTmp": self.utdid_tmp or self.utdid,
            "token": self.token,
            "utdid": self.utdid,
            "os": "android",
            "osv": 30,
            "brand": "Xiaomi",
            "model": "MI 9",
            "manu": "Xiaomi",
            "userId": self.user_id,
            "launch": "other",
            "mchid": "",
            "nchid": self.channel,
            "session1": self.session1,
            "session2": self.session2,
            "bm": 1,
            "installTime": self.install_time,
            "p": 37,
            "wp": 1080,
            "launchNum": 1,
            "dayLaunchNum": 1,
            "visitor": 0,
            "supportAd": 1,
            "push": 1,
            "tstp": int(time.time() * 1000) + self.time_offset,
        }

    def call(self, cmd, params=None, timeout=PAGE_TIMEOUT):
        common_json = json.dumps(self.common(), ensure_ascii=False, separators=(",", ":"))
        body_json = json.dumps(params or {}, ensure_ascii=False, separators=(",", ":"))
        headers = {
            "datas": aes_encrypt_hex(common_json),
            "st": ST,
            "st1": native_sign(common_json + body_json),
            "Content-Type": "application/json; charset=utf-8",
        }
        body = aes_encrypt_hex(body_json).encode("ascii")
        for attempt in range(len(DOMAINS)):
            idx = (self.domain_index + attempt) % len(DOMAINS)
            self.domain_index = idx
            url = DOMAINS[idx] + PATH + "/" + str(cmd)
            raw, _ = post_bytes(url, body, headers, timeout=timeout)
            if not raw:
                continue
            try:
                outer = json.loads(raw.decode("utf-8", "ignore"))
            except ValueError:
                continue
            code = outer.get("code")
            self.last_code = code
            if isinstance(outer.get("timestamp"), (int, float)):
                self.time_offset = int(outer["timestamp"] - time.time() * 1000)
            data = outer.get("data")
            if isinstance(data, str) and data.strip():
                try:
                    outer["data"] = json.loads(aes_decrypt_text(data.strip()))
                except ValueError:
                    try:
                        outer["data"] = aes_decrypt_text(data.strip())
                    except Exception:
                        outer["data"] = None
            if _code_ok(outer):
                return outer
            # 3407 是服务端业务异常，换域名无效，直接返回避免分类页长时间转圈
            if str(code) == "3407":
                return outer
            if attempt + 1 < len(DOMAINS):
                continue
            return outer
        return {"code": -1, "msg": "request failed"}

    def init(self):
        if self.inited:
            return True
        res = self.call("1001", {
            "oaid": self.oaid, "userAgent": UA, "requestType": 1,
            "ocpcSeconds": 0, "ocpcMilliSecond": 0, "needNewGuide": 1,
        })
        uid = res.get("userId")
        if uid is None and isinstance(res.get("data"), dict):
            uid = res["data"].get("userId")
        if uid:
            self.user_id = str(uid)
            self.inited = True
        data = res.get("data")
        if isinstance(data, dict):
            cfg = data.get("configVo") or {}
            backup = cfg.get("backupDaomains") or []
            for d in backup:
                if isinstance(d, str) and d.startswith("http") and d.rstrip("/") not in DOMAINS:
                    DOMAINS.append(d.rstrip("/"))
        return self.inited


_API = _Api()

# ── 通用数据抽取（兼容不同字段名）──────────────────────────────────────

_TITLE_KEYS = ("bookName", "videoName", "dramaName", "title", "name", "seriesName", "videoTitle")
_ID_KEYS = ("bookId", "videoId", "dramaId", "seriesId", "id", "cid", "contentId")
_PIC_KEYS = ("coverWap", "cover", "coverUrl", "verticalCover", "horizontalCover", "img", "imgUrl", "pic", "poster", "thumbnail")
_DESC_KEYS = ("introduction", "intro", "description", "desc", "summary", "videoDesc", "bookDesc")
_REMARK_KEYS = ("statusTips", "remarks", "updateDesc", "subTitle", "categoryName", "statusDesc")
_URL_KEYS = ("url", "playUrl", "videoUrl", "m3u8", "streamUrl", "playPath", "videoPath", "hlsUrl", "link")
_EP_LIST_KEYS = ("chapterList", "episodeList", "videoList", "episodes", "chapters", "list", "items", "data")
_VIDEO_LIST_KEYS = ("bookList", "items", "books", "videoList", "dramaList", "list", "records", "data", "modules", "moduleList")


def _first(obj, keys, default=""):
    if not isinstance(obj, dict):
        return default
    for k in keys:
        v = obj.get(k)
        if v is None:
            continue
        if isinstance(v, (str, int, float)):
            s = str(v).strip()
            if s:
                return s
    return default


def _as_list(obj):
    if obj is None:
        return []
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        for k in ("list", "items", "records", "data", "content", "rows", "result"):
            if isinstance(obj.get(k), list):
                return obj[k]
    return []


def _walk_dicts(obj, depth=0):
    """递归遍历响应中的字典节点，用于兼容未知包装层级。"""
    if depth > 8:
        return
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            if isinstance(v, (dict, list)):
                for d in _walk_dicts(v, depth + 1):
                    yield d
    elif isinstance(obj, list):
        for v in obj:
            for d in _walk_dicts(v, depth + 1):
                yield d


def _is_media_url(s):
    s = str(s or "").strip()
    return bool(re.search(r"\.(?:m3u8|mp4|flv|ts)(?:\?|$)", s, re.I)) or s.startswith("http")


def _extract_media(obj, depth=0):
    """从任意嵌套结构里找第一个可用的播放直链。"""
    if depth > 8:
        return ""
    if isinstance(obj, str):
        return obj.strip() if _is_media_url(obj) else ""
    if isinstance(obj, list):
        for v in obj:
            got = _extract_media(v, depth + 1)
            if got:
                return got
    elif isinstance(obj, dict):
        # 优先播放相关键
        for k in _URL_KEYS:
            got = _extract_media(obj.get(k), depth + 1)
            if got:
                return got
        for k in ("playInfo", "videoInfo", "playUrlVo", "urlList", "videoUrlList"):
            if k in obj:
                got = _extract_media(obj[k], depth + 1)
                if got:
                    return got
    return ""


def _to_vod(item):
    vid = _first(item, _ID_KEYS)
    title = _first(item, _TITLE_KEYS)
    if not vid and not title:
        return None
    return {
        "vod_id": vid or title,
        "vod_name": title or vid or "",
        "vod_pic": _first(item, _PIC_KEYS),
        "vod_remarks": _first(item, _REMARK_KEYS),
        "vod_content": _first(item, _DESC_KEYS),
        "vod_year": "",
        "vod_area": "",
        "vod_actor": "",
        "vod_director": "",
        "type_name": "",
    }


def _collect_vods(obj, depth=0):
    """从响应 JSON 中抽取剧集卡片，保持顺序并去重。"""
    out, seen = [], set()
    if depth > 8:
        return out
    if isinstance(obj, list):
        for v in obj:
            for row in _collect_vods(v, depth + 1):
                key = row["vod_id"]
                if key not in seen:
                    seen.add(key)
                    out.append(row)
    elif isinstance(obj, dict):
        row = _to_vod(obj)
        if row and _first(obj, _PIC_KEYS) and row["vod_id"] not in seen:
            seen.add(row["vod_id"])
            out.append(row)
        for k in _VIDEO_LIST_KEYS:
            if k in obj and isinstance(obj[k], (list, dict)):
                for r in _collect_vods(obj[k], depth + 1):
                    if r["vod_id"] not in seen:
                        seen.add(r["vod_id"])
                        out.append(r)
    return out


def _collect_episodes(obj, depth=0):
    """从详情响应中抽取分集 [(标题, 播放编号)]。"""
    eps = []
    if depth > 8:
        return eps
    if isinstance(obj, list):
        for v in obj:
            eps.extend(_collect_episodes(v, depth + 1))
    elif isinstance(obj, dict):
        for k in _EP_LIST_KEYS:
            if not isinstance(obj.get(k), (list, dict)):
                continue
            sub = _collect_episodes(obj[k], depth + 1)
            if sub:
                return sub
        vid = _first(obj, _ID_KEYS + ("chapterId", "episodeId", "playId", "vid"))
        ep_no = _first(obj, ("chapterNo", "episodeNo", "videoIndex", "chapterIndex", "index", "serialNo"))
        ep_title = _first(obj, ("chapterName", "episodeName", "title", "name"))
        media = _extract_media(obj)
        if vid and (ep_no or ep_title or media):
            title = ep_title or ("第%s集" % ep_no if ep_no else "第%d集" % (len(eps) + 1))
            pid = media or ("%s|%s|%s" % (vid, ep_no or "", title))
            eps.append((title, pid))
    return eps


def _real_vod(item):
    """按 fh.apk 真实响应字段映射剧集卡片。"""
    if not isinstance(item, dict):
        return None
    vid = _first(item, _ID_KEYS)
    title = _first(item, _TITLE_KEYS)
    pic = _first(item, _PIC_KEYS)
    if not (vid and title and pic):
        return None
    marks = item.get("bookMark") or item.get("tags") or []
    if isinstance(marks, list):
        marks = ",".join(str(m) for m in marks if m)
    else:
        marks = str(marks)
    remark = _first(item, _REMARK_KEYS)
    if not remark and item.get("readNumTips"):
        remark = str(item["readNumTips"]) + str(item.get("readNumUnit") or "")
    if not remark and marks:
        remark = marks.split(",")[0]
    return {
        "vod_id": vid,
        "vod_name": title,
        "vod_pic": pic,
        "vod_remarks": remark,
        "vod_content": _first(item, _DESC_KEYS),
        "vod_year": "",
        "vod_area": "",
        "vod_actor": str(item.get("roleName") or ""),
        "vod_director": "",
        "type_name": marks,
    }


def _real_list(data):
    """从 1127/1128/1126/1203/1202 响应中按顺序抽取真实剧集列表。"""
    if not isinstance(data, dict):
        return []
    out, seen = [], set()
    pools = []
    for col in (data.get("columnList") or []):
        if isinstance(col, dict) and isinstance(col.get("items"), list):
            pools.append(col["items"])
    for key in ("bookList", "books", "suggestVoList", "items", "list"):
        if isinstance(data.get(key), list):
            pools.append(data[key])
    rec = data.get("recomDataResponse")
    if isinstance(rec, dict) and isinstance(rec.get("books"), list):
        pools.append(rec["books"])
    for pool in pools:
        for item in pool:
            row = _real_vod(item)
            if row and row["vod_id"] not in seen:
                seen.add(row["vod_id"])
                out.append(row)
    return out or _collect_vods(data)


def _split_vod_id(raw):
    """兼容 'bookId@@@chapterId'、'bookId|chapterId' 与纯 bookId。"""
    s = str(raw or "").strip()
    for sep in ("@@@", "|", "||"):
        if sep in s:
            a, b = s.split(sep, 1)
            return a.strip(), b.strip()
    return s, ""


def _best_video_url(data):
    """从 1301 的 chapterInfo.videoUrlVo.videoInfos 中选最优直链。"""
    if not isinstance(data, dict):
        return ""
    book = data.get("bookInfo") if isinstance(data.get("bookInfo"), dict) else {}
    ch = book.get("chapterInfo") if isinstance(book.get("chapterInfo"), dict) else {}
    if not ch and isinstance(data.get("chapterInfo"), dict):
        ch = data["chapterInfo"]
    vo = ch.get("videoUrlVo") if isinstance(ch.get("videoUrlVo"), dict) else {}
    infos = vo.get("videoInfos") or []
    urls = []
    for it in infos:
        if isinstance(it, dict):
            u = str(it.get("url") or "").strip()
            b = str(it.get("backup") or "").strip()
            if u:
                urls.append((it, u))
            if b:
                urls.append((it, b))
    if not urls:
        return _extract_media(data)
    def rank(pair):
        it = pair[0]
        hd = 1 if str(it.get("codec") or "").lower() == "h264" else 0
        res = 1080 if "1080" in str(it.get("definition") or "") else (
            720 if "720" in str(it.get("definition") or "") else 0)
        return (hd, res, 1 if "url" in it else 0)
    urls.sort(key=rank, reverse=True)
    return urls[0][1]


def _header():
    return json.dumps({"User-Agent": UA, "Referer": "https://flowerapi.kydca.cn/"},
                      ensure_ascii=False)


# ── 宿主契约 ──────────────────────────────────────────────────────────

class Spider(BaseSpider):
    def __init__(self):
        self.host = BASE
        try:
            super().__init__()
        except Exception:
            pass

    def getName(self):
        return NAME

    def init(self, extend=""):
        cfg = extend if isinstance(extend, dict) else {}
        if isinstance(extend, str) and extend.strip():
            try:
                cfg = json.loads(extend)
            except ValueError:
                cfg = {}
        if cfg.get("host"):
            _API.set_host(cfg["host"])
        # 可从真机抓包结果注入设备身份，绕过服务端对新设备的风控
        for key, attr in (("utdid", "utdid"), ("utdidTmp", "utdid_tmp"),
                          ("userId", "user_id"), ("token", "token"),
                          ("channelCode", "channel"), ("session1", "session1"),
                          ("session2", "session2"), ("oaid", "oaid")):
            if cfg.get(key):
                setattr(_API, attr, str(cfg[key]))
        if cfg.get("installTime"):
            try:
                _API.install_time = int(cfg["installTime"])
            except (TypeError, ValueError):
                pass
        if cfg.get("userId"):
            _API.inited = True
        self.host = _API.host + PATH

    def isVideoFormat(self, url):
        path = str(url or "").split("?")[0].lower()
        return path.endswith((".m3u8", ".mp4", ".flv", ".ts", ".mkv"))

    def manualVideoCheck(self):
        return False

    def getDependence(self):
        return []

    def destroy(self):
        _CACHE.clear()

    def homeContent(self, filter=False):
        res = self._home_response()
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        classes = []
        for ch in data.get("channelList") or CATEGORIES:
            cid = str(ch.get("channelId") or ch.get("id") or ch.get("type_id") or "")
            cname = str(ch.get("channelName") or ch.get("type_name") or "")
            if not cid or not cname:
                continue
            row = {"type_id": cid, "type_name": cname}
            if cname == "精选" and isinstance(data.get("tagList"), list):
                tags = [{"v": str(t.get("code") or t.get("tag") or ""),
                         "n": str(t.get("name") or "")}
                        for t in data["tagList"] if t.get("name")]
                if tags:
                    row["filter"] = {"tag": tags}
            classes.append(row)
        if not classes:
            classes = [dict(c) for c in CATEGORIES]
        return {"class": classes, "list": _real_list(data)}

    def homeVideoContent(self):
        return {"list": self.homeContent()["list"]}

    def categoryContent(self, tid, pg, filter=False, extend=None):
        page = max(1, int(pg or 1))
        tid = str(tid or "1#75")
        ext = extend if isinstance(extend, dict) else {}
        if isinstance(extend, str) and extend.strip():
            try:
                ext = json.loads(extend)
            except ValueError:
                ext = {}
        tag_code = str(ext.get("tag") or ext.get("tagCode") or ext.get("tag_code") or "")
        key = ("cat", tid, tag_code, page)
        cached = cache_get(key)
        if cached is not None:
            return cached
        _API.init()
        page_flag = ""
        if page > 1:
            prev = cache_get(("pageflag", tid, tag_code, page - 1)) or {}
            page_flag = str(prev.get("pageFlag") or "")
            if not prev.get("hasMore"):
                return {"list": [], "page": page, "pagecount": page - 1, "limit": 20, "total": 0}
        res = _API.call("1128", {
            "pageFlag": page_flag, "personalize": "off", "lastPage": False,
            "moduleId": "", "channelId": tid, "tagCode": tag_code,
        })
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        items = _real_list(data)
        has_more = bool(data.get("hasMore"))
        cache_put(("pageflag", tid, tag_code, page),
                  {"pageFlag": data.get("pageFlag") or "", "hasMore": has_more}, TTL_CAT)
        out = {
            "list": items,
            "page": page,
            "pagecount": page + 1 if has_more else page,
            "limit": len(items) or 20,
            "total": (len(items) or 20) * (page + 1 if has_more else page),
        }
        if items:
            cache_put(key, out, TTL_CAT)
        return out

    def searchContent(self, key, quick=False, pg=1):
        word = str(key or "").strip()
        page = max(1, int(pg or 1))
        if not word:
            return {"list": [], "page": page}
        ck = ("search", word, page)
        cached = cache_get(ck)
        if cached is not None:
            return cached
        _API.init()
        res = _API.call("1203", {"keyWord": word, "page": page})
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        items = _real_list(data)
        if not items:
            res = _API.call("1202", {"keyWord": word})
            data = res.get("data") if isinstance(res.get("data"), dict) else {}
            items = _real_list(data)
        out = {"list": items, "page": page}
        if items:
            cache_put(ck, out, TTL_SEARCH)
        return out

    def detailContent(self, ids):
        vod_id = ids[0] if isinstance(ids, (list, tuple)) and ids else str(ids or "")
        vod_id = str(vod_id).strip()
        if not vod_id:
            return {"list": []}
        ck = ("detail", vod_id)
        cached = cache_get(ck)
        if cached is not None:
            return cached
        _API.init()
        bid, cid = _split_vod_id(vod_id)
        params = {"bookId": bid}
        if cid:
            params["chapterId"] = cid
        res = _API.call("1301", params)
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        info = data.get("bookInfo") if isinstance(data.get("bookInfo"), dict) else {}
        vod = _real_vod(info) or _real_vod(data) or _to_vod(info) or {
            "vod_id": bid, "vod_name": "", "vod_pic": "", "vod_remarks": "",
            "vod_content": "", "vod_year": "", "vod_area": "",
            "vod_actor": "", "vod_director": "", "type_name": "",
        }
        vod["vod_id"] = bid
        eps = []
        for ch in (data.get("chapterList") or []):
            if not isinstance(ch, dict):
                continue
            chid = str(ch.get("chapterId") or "")
            title = str(ch.get("chapterName") or "第%d集" % (len(eps) + 1))
            if chid:
                eps.append((title, "%s@@@%s" % (bid, chid)))
        if not eps:
            ch = info.get("chapterInfo") if isinstance(info.get("chapterInfo"), dict) else {}
            if ch.get("chapterId"):
                eps = [(str(ch.get("chapterName") or "正片"),
                        "%s@@@%s" % (bid, ch["chapterId"]))]
        vod["vod_play_from"] = "繁花"
        vod["vod_play_url"] = "#".join("%s$%s" % (t, pid) for t, pid in eps)
        out = {"list": [vod]}
        cache_put(ck, out, TTL_DETAIL)
        return out

    def playerContent(self, flag, id, vipFlags=None):
        play_id = str(id or "").strip()
        header = _header()
        if not play_id:
            return {"parse": 0, "url": "", "header": header}
        if play_id.startswith("http") or self.isVideoFormat(play_id):
            return {"parse": 0, "url": play_id, "header": header,
                    "format": "m3u8" if ".m3u8" in play_id else "mp4"}
        ck = ("play", play_id)
        cached = cache_get(ck)
        if cached is not None:
            return cached
        _API.init()
        bid, cid = _split_vod_id(play_id)
        media = ""
        if bid and cid:
            res = _API.call("1301", {"bookId": bid, "chapterId": cid}, timeout=PLAY_TIMEOUT)
            media = _best_video_url(res.get("data") if isinstance(res.get("data"), dict) else {})
        if not media:
            res = _API.call("1301", {"bookId": bid}, timeout=PLAY_TIMEOUT)
            media = _best_video_url(res.get("data") if isinstance(res.get("data"), dict) else {})
        if media and media.startswith("//"):
            media = "https:" + media
        out = {
            "parse": 0,
            "url": media,
            "header": header,
            "format": "m3u8" if ".m3u8" in media else "mp4",
        }
        if media:
            cache_put(ck, out, TTL_PLAY)
        return out

    # ── 内部 ──────────────────────────────────────────────────────────

    def _home_response(self):
        ck = ("home1127",)
        cached = cache_get(ck)
        if cached is not None:
            return cached
        _API.init()
        res = _API.call("1127", {"personalize": "off"})
        if _code_ok(res):
            cache_put(ck, res, TTL_CAT)
            return res
        return _API.call("1126", {"support265": 1})
