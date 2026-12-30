# -*- coding: utf-8 -*-
'''麦萌短剧（com.maiyawx.playlet 2.3.7）小果 PY 源 v1.0.0

接口逆向自 APK（appsecapi.youmanvideo.com/prod-api）：
  请求体 AES-256-ECB + PKCS7 -> base64，头 encrypt-key 为 RSA 封装；
  响应头 encrypt-key 用 RSA 私钥解出 AES 密钥，再解 body。
  播放走 volcengine VOD GetPlayInfo（token 来自分集的 playAuthToken）。

init(extend) 可传 JSON：{"unlock": true} 是否尝试自动解锁锁定集。
'''

import base64
import json
import re
import struct
import threading
import time
import urllib.request
import urllib.error

try:
    from base.spider import Spider as _Base
except Exception:
    class _Base(object):
        pass

VERSION = '1.0.2'
NAME = '麦萌短剧'

API = 'https://appsecapi.youmanvideo.com/prod-api'
VOD = 'https://vod.volcengineapi.com/'
REFERER = 'https://maimengapi.youmanvideo.com/'
UA = 'okhttp/4.9.0'
APP_VER = '2.3.7'

AES_KEY = b'0123456789abcdef0123456789abcdef'
ENC_KEY = 'DI+IayDpgdnkIjLy6WIBt699E9L7NFjww85ROPAq3Ups204KdV78Vt+dpAsgc2/PhqlpMgJNc8i2mKOujJGadQ0o8UQtkWzop3eH+xbAdr/L4b1PGPy29h65Z1SnjlMWar8uurLdx2NFf1TOmQW8JsMatiguBt9MdZ4ZMbnaHW99hMRPAOPIiZ9WVgaIKYU7oW2VaJhod45hjoVurAHnchSFc7d37rRi9NrnXrOiVLayN3oEXRYotUAr9qHeEunbP89NoCyMnY21MrmxYhUHt7DHBJ+LPc9AwWGdVMyfbND2DIefcy06gkJY7omsLV1/+wnFbbDD+Kp/CB4KqkLnTw=='
RSA_N = int('a0d58ffae08514791fdf9cf283ab7f7a83db4ffdd5efd970fed978ab69c67217298fa841bfe7693eb0c7379daaaa026cf068a1966f0f33797bb90212d1986426c68ad63672239d87126b4b01204b067f88c5d7291f9a39fcb190a4fa31687162b2ba42f063ee4ea2a66b6770b324aeea252ab29b80db6fe0a560d3355555fd38c06c5e7c651f0a287533a61cee8834c94147005e7e66047736d279d693341315d5a966097b4fcc1da7996e421daa905132c0437f1a7980c00577ab0f59c22fe127e99cb06af9f5fa0fb98ba19eb66afc91e85f41e7701949d530cb1d027c0ee94dff16449648155c10b74b3ee6ee6ca8eff9d46f6de1d4b1c4785b23cdd16385', 16)
RSA_D = int('413d5fe20c20ef6512a0ca313567e395f6d6876417dbeb0002e0842a4405d351c1f21bf64fb9b6df4f2600515c610a0ad69a1ab1c2eb0f9e3fa99445bdef6af0afa8b1abf430ae3d942321919b5fd38af81808670e02a972ef341537c7c2edfb73344ae2e8264a8f7fa2219b7d8f6bc45ebf2b2418e8ea40ddd4a0d8097d8ff148b7f55a1119cb96f841bdd3906842f8ff313665676aec60b02e9eb6130311a35bc32fae0b925d78702e8d6a9e25deb0740cd84164be33bc2d4e4f9e64a5246619b092852f0408311ca309e1cc139c76c0ee7272a4292cfb57d268e4bec8a8d3cfa48d88dec80dd532af79f19520af966d615eb627242ab47da5e05585fe3821', 16)

FALLBACK_CATEGORIES = [
    {'type_id': '1867023386582896641', 'type_name': '推荐'},
    {'type_id': '1867025217421758465', 'type_name': '新剧'},
    {'type_id': '2005939646148382721', 'type_name': '男频'},
    {'type_id': '2005946992899657729', 'type_name': '女频'},
    {'type_id': '1875019130537029633', 'type_name': '年度好剧'},
    {'type_id': '1912803771955630081', 'type_name': 'VIP尊享'},
]

HEADERS = {
    'os': '1',
    'version': APP_VER,
    'channel': '02',
    'pkgName': 'com.maiyawx.playlet',
    'User-Agent': UA,
    'Accept': 'application/json',
}


# ---------------- AES-256 ECB + PKCS7 ----------------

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

_INV = [0] * 256
for _i in range(256):
    _INV[_SBOX[_i]] = _i


_AES_BACKEND = 'py'
try:
    from Crypto.Cipher import AES as _CipherAES
    _AES_BACKEND = 'pycryptodome'
except Exception:
    try:
        from cryptography.hazmat.primitives.ciphers import (
            Cipher as _Cipher, algorithms as _alg, modes as _modes)
        _AES_BACKEND = 'cryptography'
    except Exception:
        pass


def _xt(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def _mul(a, b):
    p = 0
    while b:
        if b & 1:
            p ^= a
        a = _xt(a)
        b >>= 1
    return p & 0xff


def _word(b0, b1, b2, b3):
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)


_RK_CACHE = {}


def _expand(key):
    """返回打包后的轮密钥 (rk, nr)，按 key 缓存避免每包重复扩展。"""
    hit = _RK_CACHE.get(key)
    if hit is not None:
        return hit
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[x] for x in t]
            t[0] ^= rcon
            rcon = _xt(rcon)
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[x] for x in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    rk = []
    for r in range(nr + 1):
        cols = []
        for c in range(4):
            b = w[4 * r + c]
            cols.append(_word(b[0], b[1], b[2], b[3]))
        rk.append(tuple(cols))
    out = (rk, nr)
    if len(_RK_CACHE) < 16:
        _RK_CACHE[key] = out
    return out


if _AES_BACKEND == 'py':
    # T-table：把 SubBytes / ShiftRows / MixColumns 合并为查表 XOR，约快 5-6 倍
    _TE = [[0] * 256 for _ in range(4)]
    _MC = [[0] * 256 for _ in range(4)]
    _SI = [0] * 256
    for _x in range(256):
        _s = _SBOX[_x]
        _SI[_s] = _x
        _TE[0][_x] = _word(_mul(_s, 2), _s, _s, _mul(_s, 3))
        _TE[1][_x] = _word(_mul(_s, 3), _mul(_s, 2), _s, _s)
        _TE[2][_x] = _word(_s, _mul(_s, 3), _mul(_s, 2), _s)
        _TE[3][_x] = _word(_s, _s, _mul(_s, 3), _mul(_s, 2))
        _MC[0][_x] = _word(_mul(_x, 14), _mul(_x, 9), _mul(_x, 13), _mul(_x, 11))
        _MC[1][_x] = _word(_mul(_x, 11), _mul(_x, 14), _mul(_x, 9), _mul(_x, 13))
        _MC[2][_x] = _word(_mul(_x, 13), _mul(_x, 11), _mul(_x, 14), _mul(_x, 9))
        _MC[3][_x] = _word(_mul(_x, 9), _mul(_x, 13), _mul(_x, 11), _mul(_x, 14))

    def _enc_block(b, w, nr):
        c0, c1, c2, c3 = struct.unpack('<4I', b)
        t0, t1, t2, t3 = _TE
        sbox = _SBOX
        k = w[0]
        c0 ^= k[0]
        c1 ^= k[1]
        c2 ^= k[2]
        c3 ^= k[3]
        for rnd in range(1, nr):
            k = w[rnd]
            c0, c1, c2, c3 = (
                t0[c0 & 255] ^ t1[(c1 >> 8) & 255] ^ t2[(c2 >> 16) & 255] ^ t3[(c3 >> 24) & 255] ^ k[0],
                t0[c1 & 255] ^ t1[(c2 >> 8) & 255] ^ t2[(c3 >> 16) & 255] ^ t3[(c0 >> 24) & 255] ^ k[1],
                t0[c2 & 255] ^ t1[(c3 >> 8) & 255] ^ t2[(c0 >> 16) & 255] ^ t3[(c1 >> 24) & 255] ^ k[2],
                t0[c3 & 255] ^ t1[(c0 >> 8) & 255] ^ t2[(c1 >> 16) & 255] ^ t3[(c2 >> 24) & 255] ^ k[3],
            )
        k = w[nr]
        c0, c1, c2, c3 = (
            _word(sbox[c0 & 255], sbox[(c1 >> 8) & 255], sbox[(c2 >> 16) & 255], sbox[(c3 >> 24) & 255]) ^ k[0],
            _word(sbox[c1 & 255], sbox[(c2 >> 8) & 255], sbox[(c3 >> 16) & 255], sbox[(c0 >> 24) & 255]) ^ k[1],
            _word(sbox[c2 & 255], sbox[(c3 >> 8) & 255], sbox[(c0 >> 16) & 255], sbox[(c1 >> 24) & 255]) ^ k[2],
            _word(sbox[c3 & 255], sbox[(c0 >> 8) & 255], sbox[(c1 >> 16) & 255], sbox[(c2 >> 24) & 255]) ^ k[3],
        )
        return struct.pack('<4I', c0, c1, c2, c3)

    def _dec_block(b, w, nr):
        c0, c1, c2, c3 = struct.unpack('<4I', b)
        m0, m1, m2, m3 = _MC
        si = _SI
        k = w[nr]
        c0 ^= k[0]
        c1 ^= k[1]
        c2 ^= k[2]
        c3 ^= k[3]
        for rnd in range(nr - 1, 0, -1):
            u0 = _word(si[c0 & 255], si[(c3 >> 8) & 255], si[(c2 >> 16) & 255], si[(c1 >> 24) & 255])
            u1 = _word(si[c1 & 255], si[(c0 >> 8) & 255], si[(c3 >> 16) & 255], si[(c2 >> 24) & 255])
            u2 = _word(si[c2 & 255], si[(c1 >> 8) & 255], si[(c0 >> 16) & 255], si[(c3 >> 24) & 255])
            u3 = _word(si[c3 & 255], si[(c2 >> 8) & 255], si[(c1 >> 16) & 255], si[(c0 >> 24) & 255])
            k = w[rnd]
            u0 ^= k[0]
            u1 ^= k[1]
            u2 ^= k[2]
            u3 ^= k[3]
            c0, c1, c2, c3 = (
                m0[u0 & 255] ^ m1[(u0 >> 8) & 255] ^ m2[(u0 >> 16) & 255] ^ m3[(u0 >> 24) & 255],
                m0[u1 & 255] ^ m1[(u1 >> 8) & 255] ^ m2[(u1 >> 16) & 255] ^ m3[(u1 >> 24) & 255],
                m0[u2 & 255] ^ m1[(u2 >> 8) & 255] ^ m2[(u2 >> 16) & 255] ^ m3[(u2 >> 24) & 255],
                m0[u3 & 255] ^ m1[(u3 >> 8) & 255] ^ m2[(u3 >> 16) & 255] ^ m3[(u3 >> 24) & 255],
            )
        k = w[0]
        c0, c1, c2, c3 = (
            _word(si[c0 & 255], si[(c3 >> 8) & 255], si[(c2 >> 16) & 255], si[(c1 >> 24) & 255]) ^ k[0],
            _word(si[c1 & 255], si[(c0 >> 8) & 255], si[(c3 >> 16) & 255], si[(c2 >> 24) & 255]) ^ k[1],
            _word(si[c2 & 255], si[(c1 >> 8) & 255], si[(c0 >> 16) & 255], si[(c3 >> 24) & 255]) ^ k[2],
            _word(si[c3 & 255], si[(c2 >> 8) & 255], si[(c1 >> 16) & 255], si[(c0 >> 24) & 255]) ^ k[3],
        )
        return struct.pack('<4I', c0, c1, c2, c3)

    def aes_encrypt(data, key=AES_KEY):
        w, nr = _expand(key)
        n = 16 - len(data) % 16
        data = data + bytes(bytearray([n])) * n
        return b''.join(_enc_block(data[i:i + 16], w, nr) for i in range(0, len(data), 16))

    def aes_decrypt(data, key):
        w, nr = _expand(key)
        out = b''.join(_dec_block(data[i:i + 16], w, nr) for i in range(0, len(data) - 15, 16))
        if out:
            n = out[-1]
            if 1 <= n <= 16 and out[-n:] == bytes(bytearray([n])) * n:
                out = out[:-n]
        return out

elif _AES_BACKEND == 'pycryptodome':
    def aes_encrypt(data, key=AES_KEY):
        n = 16 - len(data) % 16
        return _CipherAES.new(key, _CipherAES.MODE_ECB).encrypt(data + bytes(bytearray([n])) * n)

    def aes_decrypt(data, key):
        out = _CipherAES.new(key, _CipherAES.MODE_ECB).decrypt(data)
        if out:
            n = out[-1]
            if 1 <= n <= 16 and out[-n:] == bytes(bytearray([n])) * n:
                out = out[:-n]
        return out

else:
    def aes_encrypt(data, key=AES_KEY):
        n = 16 - len(data) % 16
        enc = _Cipher(_alg.AES(key), _modes.ECB()).encryptor()
        return enc.update(data + bytes(bytearray([n])) * n) + enc.finalize()

    def aes_decrypt(data, key):
        dec = _Cipher(_alg.AES(key), _modes.ECB()).decryptor()
        out = dec.update(data) + dec.finalize()
        if out:
            n = out[-1]
            if 1 <= n <= 16 and out[-n:] == bytes(bytearray([n])) * n:
                out = out[:-n]
        return out


def rsa_decrypt(text):
    c = int.from_bytes(base64.b64decode(text), 'big')
    m = pow(c, RSA_D, RSA_N)
    raw = m.to_bytes(256, 'big')
    if raw[0] == 0 and raw[1] == 2:
        i = raw.find(b'\x00', 2)
        if i > 0:
            return raw[i + 1:]
    return b''


def decrypt_resp(enc_key, body):
    try:
        key = base64.b64decode(rsa_decrypt(enc_key))
        return aes_decrypt(base64.b64decode(body), key).decode('utf-8', 'replace')
    except Exception:
        return body


# ---------------- HTTP ----------------

def _post(path, payload=None, token=None, timeout=10):
    body = json.dumps(payload or {}, ensure_ascii=False).encode('utf-8')
    ct = base64.b64encode(aes_encrypt(body)).decode()
    h = dict(HEADERS)
    h['timestamp'] = str(int(time.time() * 1000))
    h['Content-Type'] = 'application/json;charset=UTF-8'
    h['encrypt-key'] = ENC_KEY
    if token:
        h['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(API + path, data=ct.encode(), headers=h, method='POST')
    ek = None
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ek = r.headers.get('encrypt-key')
            raw = r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        ek = e.headers.get('encrypt-key') if e.headers else None
        raw = e.read().decode('utf-8', 'replace')
    except Exception:
        return {'error': 'network'}
    if ek:
        raw = decrypt_resp(ek, raw)
    try:
        return json.loads(raw)
    except Exception:
        return {'_raw': raw[:300]}


def _text(v):
    return '' if v is None else str(v).strip()


def _strip(v):
    return re.sub(r'<[^>]+>', '', _text(v)).strip()


def _pick_play_url(lst):
    """选流：优先 mp4，清晰度封顶 1080p 选同档最小码率，避免选最高码率/超高清拖慢起播。"""
    cands = []
    for it in lst:
        if not isinstance(it, dict):
            continue
        u = _text(it.get('MainPlayUrl'))
        if not u:
            continue

        def _num(k):
            try:
                return int(float(it.get(k) or 0))
            except Exception:
                return 0

        sz = _num('Size')
        br = _num('Bitrate') or _num('BitRate')
        h = _num('Height')
        if not h:
            try:
                h = int(_text(it.get('Definition')).lower().replace('p', ''))
            except Exception:
                h = 0
        fmt = _text(it.get('Format')).lower()
        is_mp4 = fmt.startswith('mp4') or '.mp4' in u.split('?')[0].lower()
        cands.append((u, sz, br, h, is_mp4))
    if not cands:
        return ''
    mp4s = [c for c in cands if c[4]]
    pool = mp4s or cands
    with_h = [c for c in pool if c[3] > 0]
    if with_h:
        le1080 = [c for c in with_h if c[3] <= 1080]
        target_h = max(c[3] for c in (le1080 or with_h))
        same_h = [c for c in with_h if c[3] == target_h]
        best = min(same_h, key=lambda c: (c[1] or 10 ** 15, c[2] or 10 ** 15))
    elif len(pool) == 1:
        best = pool[0]
    elif len(pool) == 2:
        s = sorted(pool, key=lambda c: c[1])
        best = s[1]
    else:
        s = sorted(pool, key=lambda c: c[1])
        best = s[len(s) // 2]
    u = best[0]
    if u.startswith('http://'):
        u = 'https://' + u[7:]
    return u


def _map_video(item):
    try:
        total = int(item.get('totalEpisode') or 0)
    except Exception:
        total = 0
    return {
        'vod_id': _text(item.get('id')),
        'vod_name': _strip(item.get('name')),
        'vod_pic': _text(item.get('cover')),
        'vod_content': _strip(item.get('shotIntroduce')),
        'vod_remarks': ('全%d集' % total) if total else '',
        'vod_episodes': total,
        'vod_category': _strip(item.get('themeNames')),
    }


# ---- 跨实例共享缓存与请求辅助（沙箱多次重建 Spider 时避免重复登录/拉分类） ----

_SHARED = {
    'token': '',
    'device': 'dsh' + str(int(time.time() * 1000)),
    'theater': '',
    'categories': None,
    'cat_ts': 0.0,
    'refreshing': False,
    'event': None,
}
_LOCK = threading.RLock()          # 仅保护内存缓存读写，绝不跨网络请求持有
_LOGIN_LOCK = threading.Lock()     # 串行化登录，避免并发重复 visitor_login
_CAT_TTL = 1800.0
_EPS_CACHE = {}                    # vid -> (ts, recs)，跨实例共享分集缓存
_EPS_TTL = 300.0
_INFO_CACHE = {}                   # vid -> (ts, info)，跨实例共享详情缓存
_INFO_TTL = 600.0


def _visitor_login(device, timeout=8):
    now = int(time.time() * 1000)
    body = {
        'appVer': APP_VER,
        'brand': 'Xiaomi',
        'model': 'MI 9',
        'os': 'Android',
        'osVer': '11',
        'deviceCode': device,
        'deviceId': '',
        'installTime': str(now),
    }
    r = _post('/auth/visitor_login', body, timeout=timeout)
    if isinstance(r, dict) and isinstance(r.get('data'), dict):
        return _text(r['data'].get('token'))
    return ''


def _shared_token(timeout=8, force=False):
    with _LOCK:
        tok = _SHARED['token']
    if tok and not force:
        return tok
    with _LOGIN_LOCK:
        with _LOCK:
            tok = _SHARED['token']
        if tok and not force:
            return tok
        new_tok = _visitor_login(_SHARED['device'], timeout=timeout)
        if new_tok:
            with _LOCK:
                _SHARED['token'] = new_tok
        return new_tok


def _auth_failed(r):
    """仅明确的鉴权失效才触发重登重试，网络超时不重试以免翻倍等待。"""
    if not isinstance(r, dict) or 'data' in r:
        return False
    if r.get('code') in (401, 403):
        return True
    msg = str(r.get('msg') or r.get('message') or '').lower()
    return any(w in msg for w in ('token', 'unauthor', '登录', '登陆', '失效', '过期'))


def _api_call(path, payload=None, timeout=10):
    tok = _shared_token(timeout=min(timeout, 8))
    r = _post(path, payload or {}, tok, timeout=timeout)
    if isinstance(r, dict) and 'data' in r:
        return r.get('data')
    if _auth_failed(r):
        tok = _shared_token(timeout=min(timeout, 8), force=True)
        r = _post(path, payload or {}, tok, timeout=timeout)
        if isinstance(r, dict) and 'data' in r:
            return r.get('data')
    return None


def _parse_theater(d):
    if not isinstance(d, dict):
        return '', None
    theater = _text(d.get('theaterId'))
    chs = d.get('channelList') or []
    cats = []
    seen = set()

    def push(cid, cname):
        cid = _text(cid)
        cname = _text(cname)
        if not cid or not cname or cid in seen:
            return
        seen.add(cid)
        cats.append({'type_id': cid, 'type_name': cname})

    for ch in chs:
        if not isinstance(ch, dict):
            continue
        kids = ch.get('childList') or ch.get('children') or ch.get('channelList') or []
        for k in kids:
            if isinstance(k, dict):
                push(k.get('channelId'), k.get('channelName'))
        push(ch.get('channelId'), ch.get('channelName'))
    return theater, (cats or None)


def _refresh_theater(timeout=8):
    theater, cats = _parse_theater(_api_call('/video/theater/info', {}, timeout=timeout))
    with _LOCK:
        if theater:
            _SHARED['theater'] = theater
        if cats:
            _SHARED['categories'] = cats
            _SHARED['cat_ts'] = time.time()
        return _SHARED['theater'], _SHARED['categories']


class Spider(_Base):
    def __init__(self):
        try:
            super().__init__()
        except Exception:
            pass
        self._token = _SHARED['token']
        self._theater = _SHARED['theater']
        self._categories = _SHARED['categories']
        self._eps = _EPS_CACHE
        self._unlock = True
        self._device = _SHARED['device']

    def getName(self):
        return NAME

    def init(self, extend=''):
        cfg = {}
        if isinstance(extend, dict):
            cfg = extend
        elif isinstance(extend, str) and extend.strip():
            try:
                v = json.loads(extend)
                if isinstance(v, dict):
                    cfg = v
            except Exception:
                cfg = {}
        if 'unlock' in cfg:
            self._unlock = bool(cfg.get('unlock'))
        return None

    # ---- 登录与请求 ----

    def _login(self, timeout=8):
        tok = _visitor_login(self._device, timeout=timeout)
        self._token = tok
        if tok:
            with _LOCK:
                _SHARED['token'] = tok
        return tok

    def _api(self, path, payload=None, retried=False, timeout=10):
        if not self._token:
            self._token = _shared_token(timeout=min(timeout, 8))
        r = _post(path, payload or {}, self._token, timeout=timeout)
        if isinstance(r, dict) and 'data' in r:
            return r.get('data')
        if not retried and _auth_failed(r):
            with _LOCK:
                if _SHARED['token'] == self._token:
                    _SHARED['token'] = ''
            self._token = _shared_token(timeout=min(timeout, 8), force=True)
            return self._api(path, payload, True, timeout)
        return None

    # ---- 分类 ----

    def _load_theater(self, force=False, timeout=8):
        with _LOCK:
            fresh = (bool(_SHARED['categories'])
                     and time.time() - _SHARED['cat_ts'] < _CAT_TTL
                     and bool(_SHARED['theater']))
            if not force and fresh:
                self._theater = _SHARED['theater']
                self._categories = _SHARED['categories']
                return
        theater, cats = _refresh_theater(timeout=timeout)
        if theater:
            self._theater = theater
        if cats:
            self._categories = cats

    def _start_theater_bg(self, ev):
        def run():
            try:
                _refresh_theater(timeout=8)
            except Exception:
                pass
            finally:
                with _LOCK:
                    _SHARED['refreshing'] = False
                    if _SHARED.get('event') is ev:
                        _SHARED['event'] = None
                try:
                    ev.set()
                except Exception:
                    pass
        try:
            t = threading.Thread(target=run)
            t.daemon = True
            t.start()
        except Exception:
            with _LOCK:
                _SHARED['refreshing'] = False
            ev.set()

    def homeContent(self, filter=False):
        # 有缓存直接用缓存；首次给后台最多 0.8s 出真实分类，超时立即返回内置分类，绝不长阻塞
        with _LOCK:
            cats = self._categories or _SHARED.get('categories')
            fresh = bool(cats) and (time.time() - _SHARED.get('cat_ts', 0.0) < _CAT_TTL)
            owner = False
            ev = _SHARED.get('event')
            if not fresh and not _SHARED.get('refreshing'):
                _SHARED['refreshing'] = True
                ev = threading.Event()
                _SHARED['event'] = ev
                owner = True
        if owner:
            self._start_theater_bg(ev)
        if not cats and ev is not None:
            try:
                ev.wait(0.8)
            except Exception:
                pass
            with _LOCK:
                cats = _SHARED.get('categories') or cats
        if cats:
            self._categories = cats
        if not self._theater:
            self._theater = _SHARED.get('theater') or ''
        return {'class': cats or FALLBACK_CATEGORIES, 'filters': {}}

    def homeVideoContent(self):
        return {'list': []}


    # ---- 列表 ----

    def _collect(self, data):
        cols = []
        if isinstance(data, list):
            cols = data
        elif isinstance(data, dict):
            for key in ('columnList', 'columns', 'records', 'list'):
                if isinstance(data.get(key), list):
                    cols = data[key]
                    break
            else:
                cols = [data]
        out = []
        seen = set()
        for col in cols:
            if not isinstance(col, dict):
                continue
            mods = col.get('moduleList') or col.get('modules') or [col]
            for m in mods:
                if not isinstance(m, dict):
                    continue
                for v in (m.get('videoList') or m.get('videos') or []):
                    if not isinstance(v, dict):
                        continue
                    row = _map_video(v)
                    if row['vod_id'] and row['vod_id'] not in seen:
                        seen.add(row['vod_id'])
                        out.append(row)
        return out

    def categoryContent(self, tid, pg=1, filter=False, extend=None):
        try:
            pg = int(pg or 1)
        except Exception:
            pg = 1
        if pg > 1:
            return {'page': pg, 'pagecount': pg, 'limit': 0, 'total': 0, 'list': []}
        if not self._theater:
            self._theater = _SHARED.get('theater') or ''
        if not self._theater:
            self._load_theater(timeout=6)
        d = self._api('/video/theater/channel/video', {
            'theaterId': self._theater,
            'channelId': _text(tid),
            'pageNum': 1,
            'pageSize': 30,
        })
        rows = self._collect(d)
        return {'page': 1, 'pagecount': 2 if rows else 1, 'limit': len(rows),
                'total': len(rows), 'list': rows}

    def _rows(self, data):
        out = []
        if isinstance(data, dict):
            for key in ('records', 'list', 'videoList', 'dataList'):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
        if isinstance(data, list):
            for it in data:
                if not isinstance(it, dict):
                    continue
                if isinstance(it.get('videoList'), list):
                    for v in it['videoList']:
                        if isinstance(v, dict):
                            out.append(_map_video(v))
                elif 'id' in it and 'name' in it:
                    out.append(_map_video(it))
        return out

    def searchContent(self, key, quick=False, pg=1):
        try:
            pg = int(pg or 1)
        except Exception:
            pg = 1
        d = self._api('/video/appVideo/search',
                      {'name': _text(key), 'pageNum': pg, 'pageSize': 20})
        rows = self._rows(d)
        return {'page': pg, 'pagecount': pg, 'limit': len(rows),
                'total': len(rows), 'list': rows}

    # ---- 分集与详情 ----

    def _cached_eps(self, vid):
        now = time.time()
        with _LOCK:
            hit = _EPS_CACHE.get(vid)
            if hit and now - hit[0] < _EPS_TTL:
                return hit[1]
        return None

    def _fetch_episodes(self, vid):
        d = self._api('/video/appVideo/v2/episodeList',
                      {'videoId': vid, 'pageNum': 1, 'pageSize': 500}, timeout=12)
        recs = []
        if isinstance(d, dict):
            for k in ('records', 'list', 'episodeList'):
                if isinstance(d.get(k), list):
                    recs = [x for x in d[k] if isinstance(x, dict)]
                    break
        elif isinstance(d, list):
            recs = [x for x in d if isinstance(x, dict)]
        recs.sort(key=lambda x: int(x.get('episodeNo') or 0))
        if recs:
            with _LOCK:
                _EPS_CACHE[vid] = (time.time(), recs)
        return recs

    def _episodes(self, vid, refresh=False):
        if not refresh:
            cached = self._cached_eps(vid)
            if cached is not None:
                return cached
        return self._fetch_episodes(vid)

    def _cached_info(self, vid):
        now = time.time()
        with _LOCK:
            hit = _INFO_CACHE.get(vid)
            if hit and now - hit[0] < _INFO_TTL:
                return hit[1]
        return None

    def _run_detail_info(self, vid, box):
        try:
            d = self._api('/video/appVideo/detail', {'videoId': vid}, timeout=12)
            info = d if isinstance(d, dict) else {}
        except Exception:
            info = {}
        if info:
            with _LOCK:
                _INFO_CACHE[vid] = (time.time(), info)
        box['info'] = info

    def _run_detail_eps(self, vid, box):
        try:
            box['eps'] = self._episodes(vid)
        except Exception:
            box['eps'] = []

    def detailContent(self, ids):
        raw = ids[0] if isinstance(ids, (list, tuple)) and ids else (ids or '')
        vid = _text(raw).split(':')[-1]
        if not vid:
            return {'list': []}
        # 详情信息与分集列表并发拉取；已缓存则零网络；结果跨实例共享给起播复用
        need_info = self._cached_info(vid) is None
        need_eps = self._cached_eps(vid) is None
        box = {}
        threads = []
        for need, target in ((need_info, self._run_detail_info),
                             (need_eps, self._run_detail_eps)):
            if need:
                t = threading.Thread(target=target, args=(vid, box))
                t.daemon = True
                try:
                    t.start()
                    threads.append(t)
                except Exception:
                    target(vid, box)
        deadline = time.time() + 13.0
        for t in threads:
            remain = deadline - time.time()
            if remain > 0:
                t.join(remain)
        info = box.get('info')
        if info is None:
            info = self._cached_info(vid) or {}
        eps = box.get('eps')
        if eps is None:
            eps = self._cached_eps(vid) or []
        if not eps:
            return {'list': []}
        chapters = []
        for i, ep in enumerate(eps):
            no = int(ep.get('episodeNo') or (i + 1))
            title = '第%d集' % no
            chapters.append('%s$%s__%s' % (title, vid, _text(ep.get('id'))))
        total = int(info.get('totalEpisode') or 0) or len(chapters)
        vod = {
            'vod_id': vid,
            'vod_name': _strip(info.get('name')) or ('短剧 ' + vid),
            'vod_pic': _text(info.get('cover')),
            'vod_content': _strip(info.get('shotIntroduce')),
            'vod_remarks': '全%d集' % total,
            'vod_episodes': total,
            'vod_category': _strip(info.get('themeNames')),
            'vod_play_from': '麦萌线路',
            'vod_play_url': '#'.join(chapters),
        }
        return {'list': [vod]}

    # ---- 解锁（尽力而为：广告解锁上报） ----

    def _try_unlock(self, vid, ep):
        if not self._unlock:
            return False
        try:
            no = int(ep.get('episodeNo') or 0)
        except Exception:
            no = 0
        if not no:
            return False
        payload = {
            'videoId': vid,
            'videoEpisodeNo': no,
            'videoUnlockEpisodes': '1',
            'activityId': '',
            'adPositionId': '',
        }
        r = _post('/user/unlock_ad_episode', payload, self._token)
        return bool(isinstance(r, dict) and (r.get('data') or r.get('code') in (0, 200)))

    # ---- 播放 ----

    def _vod(self, token):
        q = _text(token).lstrip('?')
        if not q:
            return ''
        req = urllib.request.Request(VOD + '?' + q, headers={
            'User-Agent': UA, 'Referer': REFERER, 'Accept': '*/*'})
        try:
            with urllib.request.urlopen(req, timeout=12) as r:
                d = json.loads(r.read().decode('utf-8', 'replace'))
        except Exception:
            return ''
        if not isinstance(d, dict):
            return ''
        res = d.get('Result')
        if not isinstance(res, dict):
            return ''
        return _pick_play_url(res.get('PlayInfoList') or [])

    def playerContent(self, flag, id, vipFlags=None):
        raw = _text(id)
        vid, sep, ep_id = raw.partition('__')
        if not sep:
            return {'parse': 0, 'url': '', 'header': {}, 'error': '播放编号无效'}
        eps = self._episodes(vid)
        ep = None
        for e in eps:
            if _text(e.get('id')) == ep_id:
                ep = e
                break
        if ep is None:
            return {'parse': 0, 'url': '', 'header': {}, 'error': '找不到这一集'}
        tok = _text(ep.get('playAuthToken'))
        if not tok:
            self._try_unlock(vid, ep)
            eps = self._episodes(vid, True)
            for e in eps:
                if _text(e.get('id')) == ep_id:
                    ep = e
                    break
            tok = _text(ep.get('playAuthToken'))
        if not tok:
            return {'parse': 0, 'url': '', 'header': {},
                    'error': '第%s集未解锁：服务端未返回播放凭证' % _text(ep.get('episodeNo'))}
        token = ''
        try:
            token = json.loads(base64.b64decode(tok).decode('utf-8')).get('GetPlayInfoToken') or ''
        except Exception:
            token = ''
        if not token:
            return {'parse': 0, 'url': '', 'header': {}, 'error': '取播放凭证失败'}
        url = self._vod(token)
        if not url:
            return {'parse': 0, 'url': '', 'header': {}, 'error': '取播放地址失败'}
        return {'parse': 0, 'url': url,
                'header': {'User-Agent': UA, 'Referer': REFERER}}
