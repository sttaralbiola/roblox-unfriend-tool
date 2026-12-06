
import os
import time
import uuid
import requests

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, jsonify
)

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY") or uuid.uuid4().hex
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("RENDER") == "true"
)

# RAM storage
COOKIES = {}
PROTECTED = {}

UA = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0 Safari/537.36"
    )
}

ROBLOX_FRIENDS = "https://friends.roblox.com"
ROBLOX_USERS = "https://users.roblox.com"
ROBLOX_THUMBNAILS = "https://thumbnails.roblox.com"

# Roblox unfriend endpoint limit: 10 requests/minute.
UNFRIEND_DELAY = 6


def make_session(token):
    cookie = COOKIES.get(token)

    if not cookie:
        return None

    s = requests.Session()
    s.cookies.set(
        ".ROBLOSECURITY",
        cookie,
        domain=".roblox.com"
    )
    s.headers.update(UA)
    return s


def api(token, method, url, **kw):
    s = make_session(token)

    if not s:
        return None

    try:
        return getattr(s, method)(
            url,
            timeout=20,
            **kw
        )
    except requests.RequestException:
        return None
    finally:
        s.close()


def get_authenticated_user(token):
    r = api(
        token,
        "get",
        f"{ROBLOX_USERS}/v1/users/authenticated"
    )

    if r is not None and r.status_code == 200:
        try:
            return r.json()
        except ValueError:
            pass

    return None


def do_unfriend(token, user_id):
    """Unfriend with CSRF retry and safe error handling."""

    s = make_session(token)

    if not s:
        return 401

    url = f"{ROBLOX_FRIENDS}/v1/users/{user_id}/unfriend"

    try:
        r = s.post(url, timeout=20)

        if r.status_code == 403:
            csrf = r.headers.get("x-csrf-token")

            if csrf:
                s.headers["x-csrf-token"] = csrf
                r = s.post(url, timeout=20)

        return r.status_code

    except requests.RequestException:
        return 0

    finally:
        s.close()


def fetch_friends(user_id, token):
    """Fetch friends, following pagination cursors when provided."""

    s = make_session(token)

    if not s:
        return []

    friends = []
    cursor = None
    seen_cursors = set()

    try:
        while True:
            params = {"limit": 100}

            if cursor:
                params["cursor"] = cursor

            r = s.get(
                f"{ROBLOX_FRIENDS}/v1/users/{user_id}/friends",
                params=params,
                timeout=30
            )

            if r.status_code != 200:
                break

            try:
                data = r.json()
            except ValueError:
                break

            friends.extend(data.get("data", []))

            next_cursor = data.get("nextPageCursor")

            if not next_cursor or next_cursor in seen_cursors:
                break

            seen_cursors.add(next_cursor)
            cursor = next_cursor

    except requests.RequestException:
        pass

    finally:
        s.close()

    return friends


def fetch_headshots(ids):
    out = {}

    for i in range(0, len(ids), 50):
        chunk = ids[i:i + 50]

        try:
            r = requests.get(
                f"{ROBLOX_THUMBNAILS}/v1/users/avatar-headshot",
                params={
                    "userIds": ",".join(map(str, chunk)),
                    "size": "48x48",
                    "format": "Png"
                },
                headers=UA,
                timeout=20
            )

            if r.status_code == 200:
                for item in r.json().get("data", []):
                    out[item["targetId"]] = item.get(
                        "imageUrl", ""
                    )

        except (requests.RequestException, ValueError, KeyError):
            continue

    return out


def get_token():
    token = session.get("token")

    if token and token in COOKIES:
        return token

    return None


# ---------------- Routes ----------------

@app.route("/")
def home():
    if get_token():
        return redirect(url_for("dashboard"))

    return render_template("index.html", error=None)


@app.route("/login", methods=["POST"])
def login():
    cookie = request.form.get("cookie", "").strip()

    if not cookie:
        return render_template(
            "index.html",
            error="Walang nilagay na cookie."
        )

    token = uuid.uuid4().hex

    COOKIES[token] = cookie
    PROTECTED[token] = set()

    info = get_authenticated_user(token)

    if not info:
        COOKIES.pop(token, None)
        PROTECTED.pop(token, None)

        return render_template(
            "index.html",
            error=(
                "Invalid o expired ang cookie. "
                "Kopyahin mo ulit yung buong .ROBLOSECURITY value."
            )
        )

    session.clear()
    session["token"] = token

    return redirect(url_for("dashboard"))


@app.route("/logout")
def logout():
    t = session.pop("token", None)

    if t:
        COOKIES.pop(t, None)
        PROTECTED.pop(t, None)

    return redirect(url_for("home"))


@app.route("/dashboard")
def dashboard():
    t = get_token()

    if not t:
        return redirect(url_for("home"))

    info = get_authenticated_user(t)

    if not info:
        return redirect(url_for("logout"))

    friends = fetch_friends(info["id"], t)

    pics = fetch_headshots(
        [f["id"] for f in friends if "id" in f]
    )

    return render_template(
        "dashboard.html",
        user=info,
        friends=friends,
        pics=pics,
        protected=sorted(PROTECTED.get(t, set()))
    )


@app.route("/api/protect", methods=["POST"])
def protect():
    t = get_token()

    if not t:
        return jsonify({
            "ok": False,
            "error": "Session expired. Login ka ulit."
        }), 401

    d = request.get_json(silent=True)

    if not isinstance(d, dict):
        return jsonify({
            "ok": False,
            "error": "Invalid request."
        }), 400

    try:
        uid = int(d.get("id"))
    except (TypeError, ValueError):
        return jsonify({
            "ok": False,
            "error": "Invalid user ID."
        }), 400

    if uid <= 0:
        return jsonify({
            "ok": False,
            "error": "Invalid user ID."
        }), 400

    on = d.get("on") is True

    PROTECTED.setdefault(t, set())

    if on:
        PROTECTED[t].add(uid)
    else:
        PROTECTED[t].discard(uid)

    return jsonify({"ok": True})


@app.route("/api/unfriend", methods=["POST"])
def unfriend():
    t = get_token()

    if not t:
        return jsonify({
            "ok": False,
            "error": "Session expired. Login ka ulit."
        }), 401

    d = request.get_json(silent=True)

    if not isinstance(d, dict):
        return jsonify({
            "ok": False,
            "error": "Invalid request."
        }), 400

    raw_ids = d.get("ids", [])

    if not isinstance(raw_ids, list):
        return jsonify({
            "ok": False,
            "error": "IDs must be a list."
        }), 400

    if len(raw_ids) > 100:
        return jsonify({
            "ok": False,
            "error": "Maximum 100 selected users per request."
        }), 400

    ids = []

    try:
        for value in raw_ids:
            uid = int(value)

            if uid <= 0:
                raise ValueError

            if uid not in ids:
                ids.append(uid)

    except (TypeError, ValueError):
        return jsonify({
            "ok": False,
            "error": "Invalid user ID."
        }), 400

    prot = PROTECTED.get(t, set())

    # Never unfriend protected users.
    ids = [uid for uid in ids if uid not in prot]

    ok = []
    failed = []
    rate_limited = False

    for index, uid in enumerate(ids):
        code = do_unfriend(t, uid)

        if code == 200:
            ok.append(uid)

        elif code == 429:
            failed.append({
                "id": uid,
                "code": 429
            })
            rate_limited = True
            break

        else:
            failed.append({
                "id": uid,
                "code": code
            })

        # Respect the endpoint rate limit.
        if index < len(ids) - 1:
            time.sleep(UNFRIEND_DELAY)

    return jsonify({
        "ok": True,
        "unfriended": ok,
        "failed": failed,
        "rate_limited": rate_limited,
        "remaining": len(ids) - len(ok) - len(failed)
    })


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
