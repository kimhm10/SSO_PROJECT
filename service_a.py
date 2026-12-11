import os
import base64
import secrets
from urllib import response
from flask import request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from urllib.parse import urlencode
from flask import Flask, render_template, redirect, session
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv

# .env 파일에서 환경 변수 불러오기
load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_A"]

# 서비스 A의 세션 쿠키를 별도로 관리
app.config["SESSION_COOKIE_NAME"] = "service_a_session"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Keycloak 환경 설정
KEYCLOAK_URL = os.environ["KEYCLOAK_URL"]
REALM = os.environ["KEYCLOAK_REALM"]
CLIENT_ID = os.environ["CLIENT_A_ID"]
CLIENT_SECRET = os.environ["CLIENT_A_SECRET"]

ISSUER = f"{KEYCLOAK_URL}/realms/{REALM}"

# AES-256 비밀키 불러오기
AES_KEY = bytes.fromhex(os.environ["AES_KEY"])

# 256비트 키인지 확인
if len(AES_KEY) != 32:
    raise ValueError("AES_KEY는 32바이트여야 합니다.")

# AES-GCM 객체 생성
aesgcm = AESGCM(AES_KEY)

# 요청 데이터 크기 제한
app.config["MAX_CONTENT_LENGTH"] = 65536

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

    if user and "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    return render_template("service_a.html", user=user)

# Keycloak 로그인 요청
@app.route("/login")
def login():
    return oauth.keycloak.authorize_redirect(
        "http://localhost:5000/callback"
    )

# 로그인 완료 후 인증 정보 처리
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

# Keycloak 로그아웃
@app.route("/logout")
def logout():
    id_token = session.get("id_token")
    session.clear()

    params = {
        "client_id": CLIENT_ID,
        "post_logout_redirect_uri": "http://localhost:5000/"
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

# AES 암호화 및 복호화 처리
@app.route("/crypto", methods=["POST"])
def crypto():
    # 로그인 여부 확인
    user = session.get("user")

    if not user:
        return redirect("/login")

    # 요청 위조 방지
    csrf_token = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")

    if not expected or not secrets.compare_digest(
        csrf_token, expected
    ):
        return "잘못된 요청입니다.", 403

    text = request.form.get("text", "")
    action = request.form.get("action")
    result = ""
    error = ""

    try:
        if not text:
            error = "문자열을 입력해 주세요."

        elif action == "encrypt":
            # 매번 새로운 12바이트 Nonce 생성
            nonce = os.urandom(12)

            # UTF-8 문자열을 AES-GCM으로 암호화
            ciphertext = aesgcm.encrypt(
                nonce, text.encode("utf-8"), None
            )

            # Nonce와 암호문을 결합한 후 Base64 변환
            result = base64.b64encode(
                nonce + ciphertext
            ).decode("utf-8")

        elif action == "decrypt":
            # Base64 문자열을 바이트로 변환
            data = base64.b64decode(text, validate=True)

            if len(data) < 28:
                raise ValueError("잘못된 암호문")

            # Nonce와 암호문 분리
            nonce = data[:12]
            ciphertext = data[12:]

            # AES-GCM 복호화 및 무결성 검증
            plaintext = aesgcm.decrypt(
                nonce, ciphertext, None
            )

            result = plaintext.decode("utf-8")

        else:
            error = "잘못된 작업입니다."

    except InvalidTag:
        error = "암호문이 변조되었거나 비밀키가 일치하지 않습니다."

    except (ValueError, UnicodeError):
        error = "올바른 암호문을 입력해 주세요."

    return render_template(
        "service_a.html",
        user=user,
        text=text,
        result=result,
        error=error
    )

# 인증 화면의 브라우저 캐시 방지
@app.after_request
def prevent_cache(response):
    response.headers["Cache-Control"] = "no-store"
    return response

# 서비스 A 서버 실행
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)