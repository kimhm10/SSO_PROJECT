import os
import hashlib
import secrets
from urllib import response
from urllib.parse import urlencode
from flask import Flask, render_template, redirect, session, request
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv

# 환경 변수 불러오기
load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_B"]

# 서비스 B의 독립적인 세션 설정
app.config["SESSION_COOKIE_NAME"] = "service_b_session"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 65536

# Keycloak 환경 설정
KEYCLOAK_URL = os.environ["KEYCLOAK_URL"]
REALM = os.environ["KEYCLOAK_REALM"]
CLIENT_ID = os.environ["CLIENT_B_ID"]
CLIENT_SECRET = os.environ["CLIENT_B_SECRET"]

ISSUER = f"{KEYCLOAK_URL}/realms/{REALM}"

# Keycloak OpenID Connect 인증 등록
oauth = OAuth(app)

oauth.register(
    name="keycloak",
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
    server_metadata_url=(
        f"{ISSUER}/.well-known/openid-configuration"
    ),
    client_kwargs={
        "scope": "openid profile email",
        "code_challenge_method": "S256"
    }
)

# 메인 페이지
@app.route("/")
def index():
    user = session.get("user")

    # 로그인하지 않았다면 Keycloak 인증 요청
    if not user:
        return redirect("/login")

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    return render_template("service_b.html", user=user)

# Keycloak 로그인 요청
@app.route("/login")
def login():
    return oauth.keycloak.authorize_redirect(
        "http://localhost:5001/callback"
    )

# 인증 완료 후 사용자 정보 저장
@app.route("/callback")
def callback():
    token = oauth.keycloak.authorize_access_token()
    user = token["userinfo"]

    session["user"] = {
        "username": user.get("preferred_username"),
        "name": user.get("name"),
        "email": user.get("email")
    }

    session["id_token"] = token["id_token"]

    return redirect("/")

# SHA-256 해시 생성 및 무결성 검증
@app.route("/hash", methods=["POST"])
def hash_text():
    user = session.get("user")

    if not user:
        return redirect("/login")

    # CSRF 토큰 검증
    csrf_token = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")

    if not expected or not secrets.compare_digest(
        csrf_token, expected
    ):
        return "잘못된 요청입니다.", 403

    text = request.form.get("text", "")
    original_hash = request.form.get(
        "original_hash", ""
    ).strip().lower()

    action = request.form.get("action")

    result = ""
    message = ""
    error = ""
    verified = None

    if not text:
        error = "문자열을 입력해 주세요."

    else:
        # SHA-256 해시값 생성
        result = hashlib.sha256(
            text.encode("utf-8")
        ).hexdigest()

        if action == "verify":
            # 기존 해시값 형식 검사
            if len(original_hash) != 64 or any(
                c not in "0123456789abcdef"
                for c in original_hash
            ):
                error = "올바른 SHA-256 해시값을 입력해 주세요."

            else:
                # 기존 해시값과 새로 계산한 해시값 비교
                verified = secrets.compare_digest(
                    result, original_hash
                )

                if verified:
                    message = "무결성 검증 성공: 해시값이 일치합니다."
                else:
                    message = "무결성 검증 실패: 해시값이 일치하지 않습니다."

        elif action != "generate":
            error = "잘못된 작업입니다."

    return render_template(
        "service_b.html",
        user=user,
        text=text,
        original_hash=original_hash,
        result=result,
        message=message,
        error=error,
        verified=verified
    )

# Keycloak 로그아웃
@app.route("/logout")
def logout():
    id_token = session.get("id_token")
    session.clear()

    params = {
        "client_id": CLIENT_ID,
        "post_logout_redirect_uri": "http://localhost:5001/"
    }

    if id_token:
        params["id_token_hint"] = id_token

    logout_url = (
        f"{ISSUER}/protocol/openid-connect/logout?"
        + urlencode(params)
    )

    # Keycloak 로그아웃 페이지로 이동
    response = redirect(logout_url)

    # 두 서비스의 세션 쿠키 삭제
    response.delete_cookie("service_a_session", path="/")
    response.delete_cookie("service_b_session", path="/")

    return response

# 인증 화면의 브라우저 캐시 방지
@app.after_request
def prevent_cache(response):
    response.headers["Cache-Control"] = "no-store"
    return response

# 서비스 B 서버 실행
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)