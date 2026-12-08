"""PhoneFix Lab. Cloud entry point: app.handler."""
import base64
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

WEB = Path(__file__).with_name("web")
DEVICES = {"iphone":"iPhone", "samsung":"Samsung", "xiaomi":"Xiaomi / Redmi", "other":"Другой смартфон"}
SERVICES = {"screen":"Экран", "battery":"Аккумулятор", "charging":"Разъём зарядки",
            "water":"После попадания воды", "camera":"Камера или звук", "other":"Диагностика"}
URGENCY = {"soon":"Как можно скорее", "week":"На этой неделе", "flexible":"Не срочно"}
ID_RE = re.compile(r"[0-9]{13}-[0-9a-f]{16}")
AI_URL = "https://llm.api.cloud.yandex.net/foundationModels/v1/completion"
INSTRUCTIONS = ("Ты ИИ-помощник учебного сервиса ремонта телефонов. На основе трёх полей заявки "
                "напиши менеджеру короткий комментарий на русском: что проверить и какой следующий "
                "шаг предложить. До двух коротких предложений. Не выдумывай диагноз, цену, сроки и контакты. "
                "Не давай инструкции по ремонту клиенту. Не обещай, что заявка уже согласована.")
HEADERS = {"Cache-Control":"no-store", "X-Content-Type-Options":"nosniff", "Referrer-Policy":"no-referrer",
           "Content-Security-Policy":"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"}


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


def response(status, data, mime="application/json; charset=utf-8"):
    if not isinstance(data, str):
        data = dump(data).decode()
    return {"statusCode":status,"headers":{**HEADERS, "Content-Type":mime},
            "body":data,"isBase64Encoded":False}


def eq(a, b):
    return bool(b) and isinstance(a, str) and hmac.compare_digest(a.encode(), b.encode())


def sign(raw, stamp, secret):
    return hmac.new(secret.encode(), stamp.encode() + b"." + raw, hashlib.sha256).hexdigest()


def verified(raw, headers, secret):
    stamp = headers.get("x-phonefix-time", "")
    return (re.fullmatch(r"[0-9]{10}", stamp) and abs(time.time() - int(stamp)) <= 60
            and eq(headers.get("x-phonefix-signature"), sign(raw, stamp, secret))
            and len(secret) >= 32)


def http(url, method="GET", headers=None, raw=None, timeout=7, limit=65536):
    request = urllib.request.Request(url, data=raw, headers={"User-Agent":"PhoneFix-Lab/1.0", **(headers or {})}, method=method)
    # Не пересылаем авторизацию на адрес из редиректа.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    with urllib.request.build_opener(NoRedirect).open(request, timeout=timeout) as res:
        data = res.read(limit + 1)
        if len(data) > limit:
            raise OSError("Upstream response exceeds limit")
        return data


class ObjectStorage:
    def __init__(self, token):
        bucket = os.environ["PHONEFIX_BUCKET"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket) or not token:
            raise ValueError("Invalid storage configuration")
        self.base = "https://storage.yandexcloud.net/" + bucket
        self.auth = {"Authorization":"Bearer " + token}

    def reserve(self):
        day=dt.datetime.now(dt.timezone.utc).date().isoformat()
        prefix="quota/"+day+"/"
        query=urllib.parse.urlencode({"list-type":"2","max-keys":"60","prefix":prefix})
        data=ET.fromstring(http(self.base+"?"+query,headers=self.auth))
        used={x.text for x in data.findall("./{*}Contents/{*}Key")}
        for i in range(60):
            key=prefix+f"{i:02d}"
            if key in used:
                continue
            try:
                http(self.base+"/"+key,"PUT",{**self.auth,"If-None-Match":"*",
                     "Content-Type":"text/plain"},b"1")
                return True
            except urllib.error.HTTPError as error:
                if error.code not in (409,412):
                    raise
        return False

    def put(self, item):
        http(self.base + "/demo-requests/" + item["id"] + ".json", "PUT",
             {**self.auth, "Content-Type":"application/json"}, dump(item))

    def get(self, id_):
        try:
            return json.loads(http(self.base + "/demo-requests/" + id_ + ".json", headers=self.auth))
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            raise

    def list(self):
        params = urllib.parse.urlencode({"list-type":"2", "prefix":"demo-requests/", "max-keys":"12"})
        xml = ET.fromstring(http(self.base + "?" + params, headers=self.auth))
        keys = [x.text.rsplit("/", 1)[-1].removesuffix(".json")
                for x in xml.findall("./{*}Contents/{*}Key") if x.text]
        with ThreadPoolExecutor(max_workers=6) as pool:
            return [x for x in pool.map(self.get, [k for k in keys if ID_RE.fullmatch(k)]) if x]


class LocalStorage:
    def __init__(self):
        self.filename = os.environ["PHONEFIX_LOCAL_DB"]
        with sqlite3.connect(self.filename) as con:
            con.execute("CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY, payload TEXT NOT NULL)")

    def reserve(self):
        return True

    def put(self, item):
        with sqlite3.connect(self.filename) as con:
            con.execute("INSERT OR REPLACE INTO requests VALUES(?, ?)", (item["id"],dump(item).decode()))

    def get(self, id_):
        with sqlite3.connect(self.filename) as con:
            row = con.execute("SELECT payload FROM requests WHERE id=?", (id_,)).fetchone()
        return json.loads(row[0]) if row else None

    def list(self):
        with sqlite3.connect(self.filename) as con:
            rows = con.execute("SELECT payload FROM requests ORDER BY id LIMIT 12").fetchall()
        return [json.loads(row[0]) for row in rows]


def iam(context):
    return (getattr(context, "token", None) or {}).get("access_token", "")


def storage(context):
    return LocalStorage() if os.environ.get("PHONEFIX_LOCAL_DB") else ObjectStorage(iam(context))


def model(item, context):
    if os.environ.get("PHONEFIX_LOCAL_MOCK") == "1" and os.environ.get("PHONEFIX_LOCAL_DB"):
        return "ТЕСТОВЫЙ ОТВЕТ (без ИИ): уточнить признаки неисправности и предложить диагностику."
    token, key = iam(context), os.environ.get("YANDEX_API_KEY", "")
    if not (token or key):
        raise ValueError("No AI Studio authorization")
    folder = os.environ.get("YC_FOLDER_ID") or getattr(context, "function_folder_id", "")
    if not re.fullmatch(r"[a-z0-9]{12,35}", folder):
        raise ValueError("No AI Studio folder")
    facts = {k:item[k] for k in ("device","service","urgency")}
    result = json.loads(http(AI_URL, "POST", {"Authorization":("Api-Key " + key) if key else ("Bearer " + token),
                       "Content-Type":"application/json","x-folder-id":folder}, dump({
        "modelUri":"gpt://" + folder + "/yandexgpt-5.1",
        "completionOptions":{"stream":False,"temperature":0.2,"maxTokens":"130"},
        "messages":[{"role":"system","text":INSTRUCTIONS},{"role":"user","text":dump(facts).decode()}]
    }),timeout=22))
    comment = result["result"]["alternatives"][0]["message"]["text"].strip()
    if not comment:
        raise ValueError("Empty AI Studio response")
    return comment[:650]


def send_webhook(context, raw, secret):
    stamp = str(int(time.time()))
    local = os.environ.get("PHONEFIX_LOCAL_WEBHOOK_URL")
    if os.environ.get("PHONEFIX_LOCAL_DB") and local:
        url = local
    else:
        id_ = os.environ.get("PHONEFIX_FUNCTION_ID") or getattr(context, "function_name", "")
        if not re.fullmatch(r"[a-z0-9]{12,35}", id_):
            raise ValueError("No function id")
        url = "https://functions.yandexcloud.net/" + id_ + "?route=webhook"
    return json.loads(http(url, "POST", {"Content-Type":"application/json",
        "X-PhoneFix-Time":stamp,"X-PhoneFix-Signature":sign(raw, stamp, secret)},raw,timeout=32))


def parse(raw):
    try:
        o = json.loads(raw)
    except (ValueError, UnicodeError):
        return None
    return o if isinstance(o,dict) else None


def allowed(o):
    return (o and set(o) == {"device","service","urgency"} and
            all(isinstance(o[k],str) for k in o) and
            o["device"] in DEVICES and o["service"] in SERVICES and o["urgency"] in URGENCY
           )


def handler(event, context):
    try:
        return handle(event, context)
    except Exception as error:
        logging.warning("PhoneFix request failed: %s (%s)", type(error).__name__, getattr(error,"code",""))
        return response(503, {"error":"unavailable"})


def handle(event, context):
    method = event.get("httpMethod")
    route = (event.get("queryStringParameters") or {}).get("route", "home")
    head = {k.lower():v for k,v in (event.get("headers") or {}).items() if isinstance(v,str)}
    assets = {"home":("index.html","text/html"),"style":("styles.css","text/css"),"script":("main.js","text/javascript")}
    if method == "GET" and route in assets:
        path, mime = assets[route]
        return response(200, (WEB/path).read_text(encoding="utf-8"), mime + "; charset=utf-8")
    if method == "GET" and route == "feed":
        return response(200,{"entries":storage(context).list()})
    if method != "POST" or route not in ("apply","webhook"):
        return response(404,{"error":"not_found"})
    body = event.get("body") or ""
    if not isinstance(body,str) or len(body) > 2048:
        return response(413,{"error":"invalid"})
    if head.get("content-type","").split(";")[0].strip().lower() != "application/json":
        return response(415,{"error":"invalid"})
    try:
        raw = base64.b64decode(body,validate=True) if event.get("isBase64Encoded") else body.encode()
    except ValueError:
        return response(400,{"error":"invalid"})
    if len(raw) > 2048:
        return response(413,{"error":"invalid"})
    secret = os.environ.get("PHONEFIX_WEBHOOK_SECRET","")
    if len(secret) < 32:
        return response(503,{"error":"unavailable"})
    if route == "webhook":
        if not verified(raw, head, secret):
            return response(401,{"error":"denied"})
        o = parse(raw)
        id_ = o.get("id") if o else None
        if not isinstance(id_,str) or not ID_RE.fullmatch(id_) or set(o) != {"id"}:
            return response(400,{"error":"invalid"})
        db = storage(context)
        item = db.get(id_)
        if not item:
            return response(404,{"error":"not_found"})
        if item["status"] != "pending":
            return response(200,{"status":item["status"]})
        try:
            item["comment"] = model(item, context)
            item["status"] = "done"
        except Exception as error:
            logging.warning("AI Studio request failed: %s (%s)",type(error).__name__,getattr(error,"code",""))
            item["status"] = "agent_error"
            db.put(item)
            return response(200,{"status":"agent_error","upstream_status":getattr(error,"code",None),"kind":type(error).__name__})
        db.put(item)
        return response(200,{"status":item["status"]})
    o = parse(raw)
    if not allowed(o):
        return response(400,{"error":"invalid"})
    id_ = f"{9999999999999 - int(time.time()*1000):013d}-{uuid.uuid4().hex[:16]}"
    item = {"id":id_,"created":dt.datetime.now(dt.timezone.utc).isoformat(),
            "device":DEVICES[o["device"]],"service":SERVICES[o["service"]],
            "urgency":URGENCY[o["urgency"]],"status":"pending","comment":""}
    db = storage(context)
    if not db.reserve():
        return response(429,{"error":"quota"})
    db.put(item)
    try:
        final = send_webhook(context,dump({"id":id_}),secret)
        return response(201,{"id":id_,"status":final["status"],"delivery":"https",
                             **({"upstream_status":final.get("upstream_status"),"kind":final.get("kind")} if final["status"]=="agent_error" else {})})
    except Exception as error:
        logging.warning("Webhook response not confirmed: %s",type(error).__name__)
        # Тайм-аут не означает, что агент не работает; не перезаписываем сохранённый результат.
        # Временная ошибка HTTP без подтверждённого ответа: тот же обработчик принимает
        # то же подписанное тело внутри функции. Удачный HTTPS-вызов ничего не дублирует.
        # При тайм-ауте повтор не делаем: исходный вызов мог быть ещё в работе.
        status_code = getattr(error, "code", None)
        if isinstance(error, ValueError) or status_code in (400,401,403,404,429,500,502,503) or (isinstance(error, urllib.error.URLError) and not isinstance(error.reason, TimeoutError)):
            stamp = str(int(time.time()))
            payload = dump({"id":id_})
            if db.get(id_)["status"] == "pending":
                retry = handle({"httpMethod":"POST","queryStringParameters":{"route":"webhook"},
                    "headers":{"content-type":"application/json","x-phonefix-time":stamp,
                               "x-phonefix-signature":sign(payload,stamp,secret)},"body":payload.decode()},context)
                return response(201,{"id":id_,"status":parse(retry["body"]).get("status","pending"),
                                     "delivery":"internal_fallback","webhook_http_status":status_code})
        return response(202,{"id":id_,"status":"pending","webhook_http_status":status_code})
