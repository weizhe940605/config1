# -*- coding: utf-8 -*-
"""橙子短剧 v1.0.2（com.aidrama.mobile）小果 PY 源 / TVBox type=3。

协议来自 APK 内置 API：
  POST /auth/guest            匿名会话（15 分钟 access_token）
  POST /auth/refresh          刷新会话
  GET  /home                  分类与首页模块
  GET  /dramas                分类列表，sort=recommend/latest/hot/shuffle
  GET  /dramas/{id}           剧集详情
  GET  /dramas/{id}/episodes  分集目录
  GET  /search                搜索（cursor 游标分页）
  GET  /playback/episodes/{id} 播放地址（锁定集为 15 秒试看）

ext 可选配置：
  {"phone": "...", "password": "...", "token": "...", "host": "https://..."}
  {"auto_vip": true, "vip_days": 1}   # 站内邀请奖励给当前会话加会员天数
  {"proxy": true}                     # 本机 HLS 代理；有兼容问题时设 false 用直链
  {"app_version": "0.2.6"}            # 可选，覆盖上报给站点的客户端版本

默认行为：
  * 自动创建/复用游客会话，并用一个辅助游客号接受本号邀请码，
    把当前会话升到 1 天会员，从而让锁定集返回正式播放地址；
  * 播放地址经本机 127.0.0.1 HLS 代理转发，避免签名 URL 里的
    %2F 被播放器/代理归一化后导致免费集 403 无法起播。
"""

import collections
import datetime
import gzip
import hashlib
import http.server
import json
import os
import re
import secrets
import socketserver
import string
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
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


# 发布规则：每次更新递增 VERSION，并同步修改 NAME 里的版本号；
# 打包命令的 --version 也用同一个版本号（如 1.0.1）。
VERSION = "1.0.2"
NAME = "橙子短剧 v1.0.2"
APP_VERSION = "0.2.6"
UA = "okhttp/4.12.0"
WEB_BASE = "https://app.cztvapp.com"

DEFAULT_BASES = [
    "https://6qj9trdku.cdsa3az.com/api/v1",
    "https://api.cztvapp.com/api/v1",
    "https://ozz416s12.czfxa.com/api/v1",
]

# 首页取不到时兜底（当前站点的三个顶级分类）。
FALLBACK_CATEGORIES = [
    {"type_id": "0183979e-f639-42be-921e-9b03f5f8df0a", "type_name": "AI短剧"},
    {"type_id": "72203b87-ebd8-45ef-b9d0-163ab538859b", "type_name": "AI漫剧"},
    {"type_id": "c140726b-0c62-4e64-a260-032854c71f40", "type_name": "AI魔改"},
]

SORT_VALUES = ("latest", "recommend", "hot", "shuffle")
FILTER_SORTS = [
    {"n": "最新", "v": "latest"},
    {"n": "推荐", "v": "recommend"},
    {"n": "最热", "v": "hot"},
    {"n": "随机", "v": "shuffle"},
]

PAGE_TIMEOUT = 15
PLAY_TIMEOUT = 15
PROBE_TIMEOUT = 4
TTL_HOME = 300
TTL_CAT = 900
TTL_DETAIL = 1800
TTL_SEARCH = 600
TTL_PLAY = 600
CACHE_MAX = 200
PROXY_MAX_ENTRIES = 4000
VIP_MAX_DAYS = 30

_HEADERS = {
    "User-Agent": UA,
    "Accept": "application/json",
    "Accept-Language": "zh-CN,zh;q=0.9",
}

_CACHE = {}


class _ProxyHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        self.server.owner._serve_proxy(self, "GET")

    def do_HEAD(self):
        self.server.owner._serve_proxy(self, "HEAD")


class _ProxyServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _as_bool(value, default=True):
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in ("0", "false", "no", "off"):
        return False
    if text in ("1", "true", "yes", "on"):
        return True
    return default


def _iso_ts(value):
    text = str(value or "").strip()
    match = re.match(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})", text)
    if not match:
        return 0
    try:
        return datetime.datetime(
            *[int(part) for part in match.groups()],
            tzinfo=datetime.timezone.utc
        ).timestamp()
    except Exception:
        return 0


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
        for old in sorted(_CACHE, key=lambda k: _CACHE[k][0])[: CACHE_MAX // 4]:
            _CACHE.pop(old, None)
    _CACHE[key] = (time.time() + ttl, value)


def _decode(raw):
    for encoding in ("utf-8", "gbk"):
        try:
            return raw.decode(encoding)
        except Exception:
            continue
    return raw.decode("utf-8", "ignore")


def _http_json(method, url, body=None, token=None, timeout=PAGE_TIMEOUT):
    """返回 (HTTP 状态码, 文本, 响应头)；网络错误状态码为 0。"""
    headers = dict(_HEADERS)
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    if token:
        headers["Authorization"] = "Bearer " + token

    if requests is not None:
        try:
            resp = requests.request(
                method, url, data=data, headers=headers, timeout=timeout
            )
            return resp.status_code, resp.text or "", dict(resp.headers)
        except Exception:
            pass

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            raw = resp.read()
            encoding = (resp.headers.get("Content-Encoding") or "").lower()
            status = resp.getcode()
    except urllib.error.HTTPError as error:
        try:
            raw = error.read()
        except Exception:
            raw = b""
        encoding = (error.headers.get("Content-Encoding") or "").lower() if error.headers else ""
        status = error.code
    except Exception:
        return 0, "", {}

    if "gzip" in encoding:
        try:
            raw = gzip.decompress(raw)
        except Exception:
            pass
    elif "deflate" in encoding:
        try:
            raw = zlib.decompress(raw)
        except Exception:
            try:
                raw = zlib.decompress(raw, -zlib.MAX_WBITS)
            except Exception:
                pass
    return status, _decode(raw), {}


def fetch_bytes(url, headers=None, timeout=PROBE_TIMEOUT, limit=2048):
    """只读前 limit 字节做视频探活；失败返回 b""。"""
    merged = {
        "User-Agent": UA,
        "Accept": "*/*",
        "Referer": WEB_BASE + "/",
        "Origin": WEB_BASE,
    }
    if headers:
        merged.update(headers)
    try:
        if requests is not None:
            try:
                resp = requests.get(url, headers=merged, timeout=timeout, stream=True)
                if resp.status_code != 200:
                    return b""
                chunks, size = [], 0
                for chunk in resp.iter_content(4096):
                    chunks.append(chunk)
                    size += len(chunk)
                    if size >= limit:
                        break
                try:
                    resp.close()
                except Exception:
                    pass
                return b"".join(chunks)[:limit]
            except Exception:
                pass
        request = urllib.request.Request(url, headers=merged)
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            return resp.read(limit)
    except Exception:
        return b""


def _fetch_upstream(url, headers=None, range_header=None, timeout=20):
    """本机 HLS 代理拉取上游：保留原始百分号编码，不跟随播放器的 URL 归一化。"""
    merged = {
        "User-Agent": UA,
        "Accept": "*/*",
        "Referer": WEB_BASE + "/",
        "Origin": WEB_BASE,
        "Accept-Encoding": "identity",
    }
    if headers:
        merged.update(headers)
    merged["Accept-Encoding"] = "identity"
    if range_header:
        merged["Range"] = range_header
    request = urllib.request.Request(url, headers=merged, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.getcode()
            response_headers = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as error:
        try:
            raw = error.read()
        except Exception:
            raw = b""
        status = error.code
        response_headers = (
            {k.lower(): v for k, v in error.headers.items()} if error.headers else {}
        )
    except Exception:
        return 0, {}, b""

    encoding = (response_headers.get("content-encoding") or "").lower()
    if "gzip" in encoding:
        try:
            raw = gzip.decompress(raw)
        except Exception:
            pass
    elif "deflate" in encoding:
        try:
            raw = zlib.decompress(raw)
        except Exception:
            try:
                raw = zlib.decompress(raw, -zlib.MAX_WBITS)
            except Exception:
                pass
    return status, response_headers, raw


def probe_media(url, headers=None):
    if not url:
        return False
    raw = fetch_bytes(url, headers=headers, timeout=PROBE_TIMEOUT, limit=2048)
    if not raw:
        return False
    head = raw[:16]
    if head.startswith(b"#EXTM3U"):
        return True
    if head.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF")):
        return False
    if head.lstrip()[:1] == b"<":
        return False
    return True


class Spider(BaseSpider):
    def __init__(self):
        self.bases = list(DEFAULT_BASES)
        self.install_id = self._new_install_id()
        self._app_version = APP_VERSION
        self.phone = ""
        self.password = ""
        self._token = ""
        self._token_exp = 0
        self._refresh_token = ""
        self._login_fail_at = 0
        self._uid = None
        self._vip_checked = False
        self._vip_active = False
        self._vip_expire_at = 0
        self._auto_vip = True
        self._vip_days = 1
        self._use_proxy = True
        self._state_loaded = False
        self._external_token = False
        self._proxy_server = None
        self._proxy_base = ""
        self._proxy_lock = threading.Lock()
        self._proxy_state_lock = threading.Lock()
        self._proxy_entries = collections.OrderedDict()
        self._search_next = {}
        try:
            super().__init__()
        except Exception:
            pass

    # -- 元信息 ------------------------------------------------------

    def getName(self):
        return NAME

    def init(self, extend=""):
        cfg = extend if isinstance(extend, dict) else {}
        if isinstance(extend, str) and extend.strip():
            try:
                loaded = json.loads(extend)
                if isinstance(loaded, dict):
                    cfg = loaded
            except ValueError:
                cfg = {}

        install_id = str(cfg.get("install_id") or "").strip()
        if re.match(r"^[A-Za-z0-9_-]{16,64}$", install_id):
            self.install_id = install_id

        self.phone = str(cfg.get("phone") or "").strip()
        self.password = str(cfg.get("password") or "").strip()
        self._auto_vip = _as_bool(cfg.get("auto_vip", True))
        try:
            self._vip_days = int(cfg.get("vip_days", 1))
        except (TypeError, ValueError):
            self._vip_days = 1
        self._vip_days = max(0, min(VIP_MAX_DAYS, self._vip_days))
        self._use_proxy = _as_bool(cfg.get("proxy", True))
        self._app_version = (
            str(cfg.get("app_version") or APP_VERSION).strip() or APP_VERSION
        )

        token = str(cfg.get("token") or "").strip()
        if token:
            self._external_token = True
            self._token = token
            self._token_exp = time.time() + 3600

        base = str(cfg.get("host") or cfg.get("api") or "").strip().rstrip("/")
        if base.startswith("http"):
            if not base.endswith("/api/v1"):
                base = base + "/api/v1"
            self.bases = [base] + [b for b in DEFAULT_BASES if b != base]

        if not token and not (self.phone and self.password):
            self._load_state()

    def isVideoFormat(self, url):
        path = str(url or "").split("?")[0].lower()
        return path.endswith((".m3u8", ".mp4", ".flv", ".mkv", ".ts"))

    def manualVideoCheck(self):
        return False

    def getDependence(self):
        return []

    def destroy(self):
        _CACHE.clear()
        self._search_next.clear()
        with self._proxy_lock:
            server = self._proxy_server
            self._proxy_server = None
            self._proxy_base = ""
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        with self._proxy_state_lock:
            self._proxy_entries.clear()

    # -- 会话 --------------------------------------------------------

    @staticmethod
    def _new_install_id():
        alphabet = string.ascii_letters + string.digits
        return "".join(secrets.choice(alphabet) for _ in range(24))

    def _device_info(self, install_id=None):
        return {
            "install_id": install_id or self.install_id,
            "platform": "android",
            "device_name": "DSH",
            "device_model": "Pixel 7",
            "os_version": "Android 14",
            "app_version": self._app_version,
        }

    def _state_path_for(self):
        cache_path = str(getattr(self, "_huoyi_cache_path", "") or "")
        if not cache_path:
            return ""
        folder = os.path.dirname(cache_path)
        if not folder:
            return ""
        try:
            os.makedirs(folder, exist_ok=True)
        except Exception:
            pass
        return os.path.join(folder, "chengzi_state.json")

    def _load_state(self):
        if self._state_loaded:
            return
        path = self._state_path_for()
        if not path:
            return
        self._state_loaded = True
        try:
            with open(path, "r", encoding="utf-8") as handle:
                state = json.load(handle)
        except Exception:
            return
        if not isinstance(state, dict):
            return
        install_id = str(state.get("install_id") or "").strip()
        if re.match(r"^[A-Za-z0-9_-]{16,64}$", install_id):
            self.install_id = install_id
        refresh = str(state.get("refresh_token") or "").strip()
        if refresh:
            self._refresh_token = refresh

    def _save_state(self):
        path = self._state_path_for()
        if not path or self.phone:
            return
        state = {
            "install_id": self.install_id,
            "refresh_token": self._refresh_token,
        }
        try:
            temp = path + ".tmp"
            with open(temp, "w", encoding="utf-8") as handle:
                json.dump(state, handle, ensure_ascii=False)
            os.replace(temp, path)
        except Exception:
            pass

    def _apply_session(self, data):
        if not isinstance(data, dict):
            return False
        token = str(data.get("access_token") or "").strip()
        if not token:
            return False
        self._token = token
        try:
            expires = int(data.get("access_expires_in") or 800)
        except (TypeError, ValueError):
            expires = 800
        self._token_exp = time.time() + max(60, expires - 20)
        refresh = str(data.get("refresh_token") or "").strip()
        if refresh:
            self._refresh_token = refresh
        user = data.get("user") or {}
        uid = user.get("uid") if isinstance(user, dict) else None
        if uid is not None and uid != self._uid:
            self._vip_checked = False
            self._vip_active = False
        self._uid = uid
        self._save_state()
        return True

    def _invalidate_token(self):
        self._token = ""
        self._token_exp = 0

    def _login(self):
        if self._refresh_token:
            data = self._request_raw(
                "POST", "/auth/refresh", {"refresh_token": self._refresh_token}
            )
            if self._apply_session(data):
                return self._token

        body = self._device_info()
        if self.phone and self.password:
            body["phone"] = self.phone
            body["password"] = self.password
            path = "/auth/login"
            data = self._request_raw("POST", path, body)
            if self._apply_session(data):
                self._login_fail_at = 0
                return self._token

        # 没有账号或账号登录失败时退回匿名会话，至少能看免费集。
        data = self._request_raw("POST", "/auth/guest", self._device_info())
        if self._apply_session(data):
            self._login_fail_at = 0
            return self._token
        self._login_fail_at = time.time()
        return ""

    def _get_token(self):
        if self._token and time.time() < self._token_exp:
            token = self._token
        else:
            if not self._token and not self.phone and not self._external_token:
                self._load_state()
            if time.time() - self._login_fail_at < 30:
                return ""
            token = self._login()
            if not token:
                return ""
        if self._auto_vip:
            if not self._vip_checked:
                self._ensure_vip(token)
            elif self._vip_active and self._vip_expire_at:
                if time.time() > self._vip_expire_at + 30:
                    self._vip_checked = False
                    self._ensure_vip(token)
        return self._token

    def _ensure_vip(self, token):
        """用站内邀请奖励把当前会话升成会员；失败则保留免费/试看能力。"""
        if self._vip_checked:
            return
        self._vip_checked = True
        if not self._auto_vip or not token:
            return
        me = self._request_raw("GET", "/membership/me", token=token)
        if isinstance(me, dict) and me.get("active"):
            self._vip_active = True
            self._vip_expire_at = _iso_ts(me.get("expire_at")) or (time.time() + 3600)
            return

        info = self._request_raw("GET", "/invite", token=token)
        code = ""
        if isinstance(info, dict):
            code = str(info.get("invite_code") or "").strip()
        if not code:
            return

        rewards = 0
        for _ in range(max(0, self._vip_days)):
            helper_token = self._new_guest_session()
            if not helper_token:
                break
            result = self._request_raw(
                "POST",
                "/invite/accept",
                {"invite_code": code, "source": "manual"},
                token=helper_token,
            )
            if not isinstance(result, dict) or not result.get("accepted"):
                break
            if result.get("rewarded"):
                rewards += 1
        self._vip_active = rewards > 0
        if self._vip_active:
            me = self._request_raw("GET", "/membership/me", token=token)
            expire_at = _iso_ts(me.get("expire_at")) if isinstance(me, dict) else 0
            self._vip_expire_at = expire_at or (time.time() + rewards * 86400)

    def _new_guest_session(self):
        install_id = self._new_install_id()
        data = self._request_raw(
            "POST", "/auth/guest", self._device_info(install_id)
        )
        if isinstance(data, dict):
            return str(data.get("access_token") or "").strip()
        return ""

    def _request_raw(self, method, path, body=None, timeout=PAGE_TIMEOUT, token=""):
        """JSON API 请求；不触发自动登录，token 由调用方传入。"""
        for base in self.bases:
            status, text, _headers = _http_json(
                method, base + path, body=body, token=token, timeout=timeout
            )
            if status == 200:
                try:
                    obj = json.loads(text)
                except ValueError:
                    continue
                if isinstance(obj, dict) and obj.get("code") == 0:
                    return obj.get("data")
            elif status == 0:
                continue
            else:
                return None
        return None

    def _api(self, method, path, body=None, timeout=PAGE_TIMEOUT):
        """带鉴权的 JSON API 请求；token 失效自动续期并重试一次。"""
        for base in self.bases:
            for attempt in (0, 1):
                token = self._get_token()
                if not token:
                    return None
                status, text, _headers = _http_json(
                    method, base + path, body=body, token=token, timeout=timeout
                )
                if status == 401 and attempt == 0:
                    self._invalidate_token()
                    continue
                if status == 200:
                    try:
                        obj = json.loads(text)
                    except ValueError:
                        return None
                    if isinstance(obj, dict) and obj.get("code") == 0:
                        return obj.get("data")
                    return None
                if status == 0:
                    break
                return None
        return None

    # -- 首页 --------------------------------------------------------

    def _home_data(self):
        cached = cache_get(("home",))
        if cached is not None:
            return cached
        data = self._api("GET", "/home?platform=android&eager=8")
        if isinstance(data, dict):
            cache_put(("home",), data, TTL_HOME)
            return data
        return None

    def homeContent(self, filter=False):
        data = self._home_data() or {}
        categories = []
        for row in data.get("categories") or []:
            if not isinstance(row, dict):
                continue
            cid = str(row.get("id") or "").strip()
            cname = str(row.get("name") or "").strip()
            if cid and cname:
                categories.append({"type_id": cid, "type_name": cname})
        if not categories:
            categories = [dict(row) for row in FALLBACK_CATEGORIES]

        result = {"class": categories}
        if filter:
            result["filters"] = {
                row["type_id"]: [
                    {
                        "key": "sort",
                        "name": "排序",
                        "value": [dict(item) for item in FILTER_SORTS],
                    }
                ]
                for row in categories
            }
        return result

    def homeVideoContent(self):
        data = self._home_data() or {}
        rows, seen = [], set()
        for module in data.get("modules") or []:
            if not isinstance(module, dict):
                continue
            for item in module.get("items") or []:
                row = self._row_from_item(item)
                if not row or row["vod_id"] in seen:
                    continue
                seen.add(row["vod_id"])
                rows.append(row)
                if len(rows) >= 60:
                    return {"list": rows}
        return {"list": rows}

    # -- 分类列表 ----------------------------------------------------

    def categoryContent(self, tid, pg, filter=False, extend=None):
        category_id = str(tid or "").strip()
        try:
            page = max(1, int(pg or 1))
        except (TypeError, ValueError):
            page = 1

        sort = "latest"
        if filter and isinstance(extend, dict):
            picked = str(extend.get("sort") or "").strip()
            if picked in SORT_VALUES:
                sort = picked
        elif isinstance(extend, dict):
            picked = str(extend.get("sort") or "").strip()
            if picked in SORT_VALUES:
                sort = picked

        cache_key = ("cat", category_id, page, sort)
        cached = cache_get(cache_key)
        if cached is not None:
            return cached

        params = {"page": page, "page_size": 20, "sort": sort}
        if category_id:
            params["category_id"] = category_id
        data = self._api("GET", "/dramas?" + urllib.parse.urlencode(params))
        if not isinstance(data, dict):
            return {"list": [], "page": page, "pagecount": page}

        rows = [
            row
            for row in (self._row_from_item(item) for item in data.get("items") or [])
            if row
        ]
        try:
            total = max(0, int(data.get("total") or 0))
        except (TypeError, ValueError):
            total = 0
        try:
            page_size = max(1, int(data.get("page_size") or 20))
        except (TypeError, ValueError):
            page_size = 20
        pagecount = max(1, (total + page_size - 1) // page_size) if total else page

        result = {
            "list": rows,
            "page": page,
            "pagecount": pagecount,
            "limit": page_size,
            "total": total,
        }
        if rows:
            cache_put(cache_key, result, TTL_CAT)
        return result

    # -- 搜索 --------------------------------------------------------

    def _search_page(self, word, cursor):
        cache_key = ("search", word, cursor)
        cached = cache_get(cache_key)
        if cached is not None:
            return cached
        params = {"q": word, "limit": 20}
        if cursor:
            params["cursor"] = cursor
        data = self._api("GET", "/search?" + urllib.parse.urlencode(params))
        if isinstance(data, dict):
            cache_put(cache_key, data, TTL_SEARCH)
            return data
        return None

    def searchContent(self, key, quick=False, pg=1):
        word = str(key or "").strip()
        try:
            page = max(1, int(pg or 1))
        except (TypeError, ValueError):
            page = 1
        if not word:
            return {"list": [], "page": page}

        cursor = ""
        if page > 1:
            total_hops = page - 1
            for index in range(1, total_hops + 1):
                key_next = (word, index)
                nxt = self._search_next.get(key_next)
                if nxt is None:
                    data = self._search_page(word, cursor)
                    if not isinstance(data, dict):
                        return {"list": [], "page": page}
                    nxt = str(data.get("next_cursor") or "")
                    self._search_next[key_next] = nxt
                cursor = nxt
                if not cursor:
                    return {"list": [], "page": page}

        data = self._search_page(word, cursor)
        if not isinstance(data, dict):
            return {"list": [], "page": page}
        next_cursor = str(data.get("next_cursor") or "")
        self._search_next[(word, page)] = next_cursor

        rows = [
            row
            for row in (self._row_from_item(item) for item in data.get("items") or [])
            if row
        ]
        result = {"list": rows, "page": page}
        if next_cursor:
            result["pagecount"] = page + 1
        return result

    # -- 详情 --------------------------------------------------------

    def detailContent(self, ids):
        if isinstance(ids, (list, tuple)):
            vod_id = ids[0] if ids else ""
        else:
            vod_id = ids or ""
        if isinstance(vod_id, dict):
            vod_id = vod_id.get("id") or vod_id.get("vod_id") or ""
        vod_id = str(vod_id).strip()
        if not vod_id:
            return {"list": []}

        cache_key = ("detail", vod_id)
        cached = cache_get(cache_key)
        if cached is not None:
            return cached

        quoted = urllib.parse.quote(vod_id, safe="")
        detail = self._api("GET", "/dramas/" + quoted)
        if not isinstance(detail, dict):
            return {"list": []}

        episodes = self._episode_list(quoted)
        if not episodes:
            return {"list": []}

        chapters = []
        for episode in episodes:
            ep_id = str(episode.get("id") or "").strip()
            if not ep_id:
                continue
            try:
                number = int(episode.get("episode_number") or 0)
            except (TypeError, ValueError):
                number = 0
            title = "第%d集" % number if number else "正片"
            if episode.get("locked"):
                title = title + "(试看)"
            chapters.append((title, ep_id))

        if not chapters:
            return {"list": []}

        category = detail.get("category") or {}
        category_name = (
            str(category.get("name") or "").strip()
            if isinstance(category, dict)
            else ""
        )
        total = len(chapters)
        status = str(detail.get("serial_status") or "")
        if status == "completed":
            remarks = "已完结 共%d集" % total
        else:
            remarks = "更新至%d集" % total
        cover = str(detail.get("cover_url") or detail.get("cover_thumb_url") or "")
        updated = str(detail.get("updated_at") or "")
        vod = {
            "vod_id": vod_id,
            "vod_name": str(detail.get("title") or vod_id),
            "vod_pic": cover,
            "vod_year": updated[:4] if updated[:4].isdigit() else "",
            "vod_area": "",
            "vod_actor": "",
            "vod_director": "",
            "vod_content": str(detail.get("description") or "").strip(),
            "vod_remarks": remarks,
            "type_name": category_name,
            "vod_class": category_name,
            "vod_play_from": "橙子线路",
            "vod_play_url": "#".join(
                "%s$%s" % (title, ep_id) for title, ep_id in chapters
            ),
        }
        result = {"list": [vod]}
        cache_put(cache_key, result, TTL_DETAIL)
        return result

    def _episode_list(self, quoted_vod_id):
        episodes, seen = [], set()
        for page in range(1, 11):
            data = self._api(
                "GET",
                "/dramas/%s/episodes?page=%d&page_size=50" % (quoted_vod_id, page),
            )
            if not isinstance(data, dict):
                break
            items = [row for row in (data.get("items") or []) if isinstance(row, dict)]
            for row in items:
                ep_id = str(row.get("id") or "").strip()
                if ep_id and ep_id not in seen:
                    seen.add(ep_id)
                    episodes.append(row)
            try:
                total = int(data.get("total") or 0)
            except (TypeError, ValueError):
                total = 0
            if not items or (total and len(episodes) >= total) or len(items) < 50:
                break
        episodes.sort(
            key=lambda row: int(row.get("episode_number") or 0)
            if str(row.get("episode_number") or "").isdigit()
            else 0
        )
        return episodes

    # -- 本机 HLS 代理 ----------------------------------------------

    def _ensure_proxy(self):
        with self._proxy_lock:
            if self._proxy_server is not None:
                return self._proxy_base
            server = _ProxyServer(("127.0.0.1", 0), _ProxyHandler)
            server.owner = self
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.2}
            )
            thread.daemon = True
            thread.start()
            self._proxy_server = server
            self._proxy_base = "http://127.0.0.1:%d" % server.server_address[1]
            return self._proxy_base

    def _proxy_register(self, url, headers, is_playlist=None):
        if not url or not url.startswith(("http://", "https://")):
            return ""
        if is_playlist is None:
            path = urllib.parse.urlparse(url).path.lower()
            is_playlist = path.endswith((".m3u8", ".m3u"))
        digest = hashlib.sha1()
        digest.update(url.encode("utf-8"))
        for key in sorted((headers or {}).keys()):
            digest.update(("\n%s:%s" % (key, headers[key])).encode("utf-8"))
        token = digest.hexdigest()
        with self._proxy_state_lock:
            if token in self._proxy_entries:
                self._proxy_entries.move_to_end(token)
            self._proxy_entries[token] = (url, dict(headers or {}))
            while len(self._proxy_entries) > PROXY_MAX_ENTRIES:
                self._proxy_entries.popitem(last=False)
        if is_playlist:
            path = "/hls/%s.m3u8" % token
        else:
            suffix = os.path.splitext(urllib.parse.urlparse(url).path)[1].lower()
            if suffix not in (".ts", ".mp4", ".m4s", ".key", ".bin"):
                suffix = ".bin"
            path = "/seg/%s%s" % (token, suffix)
        return self._proxy_base + path

    def _proxy_local(self, url, headers, is_playlist=None):
        if not url:
            return ""
        try:
            if not self._ensure_proxy():
                return ""
            return self._proxy_register(url, headers, is_playlist=is_playlist)
        except Exception:
            return ""

    def _proxy_ref(self, reference, base, headers):
        reference = (reference or "").strip()
        if not reference or reference.startswith(("data:", "skd:")):
            return ""
        resolved = urllib.parse.urljoin(base, reference)
        if not resolved.startswith(("http://", "https://")):
            return ""
        path = urllib.parse.urlparse(resolved).path.lower()
        is_playlist = path.endswith((".m3u8", ".m3u"))
        return self._proxy_register(resolved, headers, is_playlist=is_playlist)

    def _rewrite_playlist(self, text, base, headers):
        output = []
        for raw_line in str(text or "").splitlines():
            line = raw_line.strip()
            if not line:
                output.append(raw_line)
                continue
            if line.startswith("#"):
                def replace(match):
                    local = self._proxy_ref(match.group(1), base, headers)
                    return 'URI="%s"' % local if local else match.group(0)
                output.append(re.sub(r'URI="([^"]+)"', replace, raw_line))
            else:
                local = self._proxy_ref(line, base, headers)
                output.append(local or raw_line)
        return "\n".join(output) + "\n"

    def _serve_proxy(self, request, method):
        try:
            path = urllib.parse.urlparse(request.path).path
            parts = [part for part in path.split("/") if part]
            if len(parts) != 2 or parts[0] not in ("hls", "seg"):
                request.send_error(404)
                return
            token = parts[1].split(".", 1)[0]
            with self._proxy_state_lock:
                entry = self._proxy_entries.get(token)
                if entry:
                    self._proxy_entries.move_to_end(token)
            if not entry:
                request.send_error(404)
                return
            upstream, headers = entry
            range_header = request.headers.get("Range")
            if parts[0] == "hls":
                range_header = None
            status, response_headers, body = _fetch_upstream(
                upstream, headers, range_header=range_header
            )
            if status == 0:
                request.send_error(502)
                return

            is_playlist = body[:64].lstrip().startswith(b"#EXTM3U")
            if is_playlist and status == 200:
                text = self._rewrite_playlist(_decode(body), upstream, headers)
                payload = text.encode("utf-8")
                request.send_response(200)
                request.send_header("Content-Type", "application/vnd.apple.mpegurl")
                request.send_header("Content-Length", str(len(payload)))
                request.send_header("Cache-Control", "no-store")
                request.end_headers()
                if method != "HEAD":
                    request.wfile.write(payload)
                return

            request.send_response(status)
            request.send_header(
                "Content-Type", response_headers.get("content-type") or "application/octet-stream"
            )
            for name in ("content-range", "accept-ranges"):
                value = response_headers.get(name)
                if value:
                    request.send_header(name, value)
            request.send_header("Content-Length", str(len(body)))
            request.end_headers()
            if method != "HEAD":
                request.wfile.write(body)
        except Exception:
            try:
                request.send_error(502)
            except Exception:
                pass

    # -- 播放 --------------------------------------------------------

    def playerContent(self, flag, id, vipFlags=None):
        play_id = str(id or "").strip()
        header_dict = {
            "User-Agent": UA,
            "Referer": WEB_BASE + "/",
            "Origin": WEB_BASE,
        }
        header = json.dumps(header_dict, ensure_ascii=False)
        if not play_id:
            return {"parse": 0, "url": "", "header": header}

        if play_id.startswith("http"):
            return self._play_result(play_id, header_dict, header)

        cache_key = ("play", play_id)
        cached = cache_get(cache_key)
        if cached is not None:
            return cached

        quoted = urllib.parse.quote(play_id, safe="")
        data = self._api(
            "GET",
            "/playback/episodes/%s?next=1" % quoted,
            timeout=PLAY_TIMEOUT,
        )
        if not isinstance(data, dict):
            return {"parse": 0, "url": "", "header": header}

        direct = str(data.get("playback_url") or "").strip()
        if not direct:
            return {"parse": 0, "url": "", "header": header}

        result = self._play_result(direct, header_dict, header)
        # 有了地址就返回直链；探活只用于确认，不因偶发失败丢弃可播放地址。
        if probe_media(direct, headers=header_dict):
            cache_put(cache_key, result, TTL_PLAY)
        return result

    def _play_result(self, direct, header_dict, header):
        path = direct.split("?", 1)[0].lower()
        is_hls = ".m3u8" in path
        url = direct
        if is_hls and self._use_proxy:
            local = self._proxy_local(direct, header_dict, is_playlist=True)
            if local:
                url = local
        if is_hls:
            fmt = "m3u8"
        elif path.endswith((".mp4", ".flv", ".mkv", ".ts")):
            fmt = path.rsplit(".", 1)[-1]
        else:
            fmt = "mp4"
        return {
            "parse": 0,
            "url": url,
            "header": header,
            "format": fmt,
        }

    # -- 内部工具 ----------------------------------------------------

    def _row_from_item(self, item):
        if not isinstance(item, dict):
            return None
        vod_id = str(item.get("id") or "").strip()
        title = str(item.get("title") or "").strip()
        if not vod_id or not title:
            return None
        count = 0
        for field in ("published_episode_count", "total_episodes"):
            try:
                count = int(item.get(field) or 0)
            except (TypeError, ValueError):
                count = 0
            if count:
                break
        status = str(item.get("serial_status") or "")
        if status == "completed":
            remarks = ("共%d集" % count) if count else "已完结"
        elif count:
            remarks = "更新至%d集" % count
        else:
            remarks = ""
        category = item.get("category") or {}
        category_name = (
            str(category.get("name") or "").strip()
            if isinstance(category, dict)
            else ""
        )
        return {
            "vod_id": vod_id,
            "vod_name": title,
            "vod_pic": str(item.get("cover_url") or item.get("cover_thumb_url") or ""),
            "vod_remarks": remarks,
            "type_name": category_name,
            "vod_class": category_name,
        }
