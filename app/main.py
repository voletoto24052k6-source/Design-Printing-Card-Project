from __future__ import annotations

import os
import base64
import io
import uuid
from typing import Any
from dotenv import load_dotenv
from functools import wraps
from typing import Any, Callable, TypeVar
from flask import abort, flash, redirect, session, url_for
import hashlib
import hmac
import re
from werkzeug.security import check_password_hash, generate_password_hash
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from pathlib import Path, PurePosixPath
from math import ceil
from flask import Blueprint, current_app, abort, render_template, request
import json
from flask import Blueprint, current_app, abort, jsonify, render_template, request, session
from decimal import Decimal, ROUND_HALF_UP
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, abort, url_for
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for, abort
from datetime import date, datetime, timedelta
from flask import Flask
from flask_wtf.csrf import CSRFProtect
from PIL import Image, ImageOps  # pip install Pillow
import secrets
from urllib.request import Request, urlopen
from urllib.parse import urlparse, urlencode
import unicodedata
from contextlib import contextmanager
from flask import g
from werkzeug.exceptions import HTTPException

def render_page(page: str, **context: Any):
    return render_template("page.html", page=page, **context)

# --- app/database/connection.py ---
load_dotenv()

def _connection_value(value: str) -> str:
    """Escape a value for an ODBC-style SQL Server connection string."""
    return "{" + value.replace("}", "}}") + "}"

def get_connection() -> Any:
    """Open SQL Server through Microsoft's mssql-python DB-API driver.

    Configure DB_SERVER and DB_NAME plus either DB_TRUSTED_CONNECTION=true
    or DB_USER/DB_PASSWORD in the process environment or a local .env file.
    The caller owns and must close the returned connection.
    """
    try:
        import mssql_python
    except ImportError as exc:
        raise RuntimeError(
            "The mssql-python driver is unavailable or Windows blocked one of "
            "its native files. Install requirements.txt and inspect CodeIntegrity "
            "events if Smart App Control blocks it."
        ) from exc

    server = os.getenv("DB_SERVER", "").strip()
    database = os.getenv("DB_NAME", "PRINTCARD").strip()
    trusted = os.getenv("DB_TRUSTED_CONNECTION", "false").strip().lower() in {
        "1", "true", "yes", "on"
    }
    if not server or not database:
        raise ValueError("Set DB_SERVER and DB_NAME in the environment or .env.")

    parts = [
        f"Server={_connection_value(server)}",
        f"Database={_connection_value(database)}",
        "Encrypt=" + os.getenv("DB_ENCRYPT", "yes").strip(),
        "TrustServerCertificate="
        + os.getenv("DB_TRUST_SERVER_CERTIFICATE", "no").strip(),
    ]
    if trusted:
        parts.append("Trusted_Connection=yes")
    else:
        username = os.getenv("DB_USER", "")
        password = os.getenv("DB_PASSWORD", "")
        if not username or not password:
            raise ValueError(
                "Set DB_USER and DB_PASSWORD, or enable DB_TRUSTED_CONNECTION."
            )
        parts.extend(
            (f"UID={_connection_value(username)}", f"PWD={_connection_value(password)}")
        )

    try:
        timeout = int(os.getenv("DB_CONNECTION_TIMEOUT", "5"))
    except ValueError as exc:
        raise ValueError("DB_CONNECTION_TIMEOUT must be a positive integer.") from exc
    if timeout < 1:
        raise ValueError("DB_CONNECTION_TIMEOUT must be a positive integer.")

    return mssql_python.connect(";".join(parts), timeout=timeout)

def check_connection() -> dict[str, Any]:
    """Connect and return the SQL Server and database names."""
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            row = cursor.execute(
                "SELECT CAST(SERVERPROPERTY('ServerName') AS nvarchar(128)), DB_NAME()"
            ).fetchone()
            return {"server": row[0], "database": row[1]}
        finally:
            cursor.close()
    finally:
        connection.close()

# --- app/auth/permissions.py ---
F = TypeVar("F", bound=Callable[..., Any])

def login_required(view: F) -> F:
    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if not (session.get("account_id") or session.get("customer_email")):
            flash("Vui lòng đăng nhập để tiếp tục.", "info")
            return redirect(url_for("auth.login", next=request.url))
        return view(*args, **kwargs)

    return wrapped  # type: ignore[return-value]

def role_required(*allowed_roles: str) -> Callable[[F], F]:
    """Fail-closed role check; only roles minted by server-side auth are trusted."""
    def decorate(view: F) -> F:
        @wraps(view)
        @login_required
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if str(session.get("role", "")).lower() not in {role.lower() for role in allowed_roles}:
                abort(403)
            return view(*args, **kwargs)

        return wrapped  # type: ignore[return-value]

    return decorate

# --- app/auth/service.py ---
_LEGACY_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")

STAFF_ROLES = {"designer": "Designer", "orderstaff": "OrderStaff", "customercare": "CustomerCare"}
STAFF_NAMES = {"designer": "Nhân viên thiết kế", "orderstaff": "Nhân viên xử lý đơn & thanh toán", "customercare": "Nhân viên chăm sóc khách hàng"}
_VALID_ROLES = {**STAFF_ROLES, "customer": "Customer", "admin": "Admin"}

def _password_matches(password: str, stored_password: str) -> tuple[bool, bool]:
    """Return (matches, needs_upgrade), supporting the SQL seed's plain passwords."""
    if stored_password.startswith(("scrypt:", "pbkdf2:")):
        try:
            return check_password_hash(stored_password, password), False
        except (ValueError, TypeError):
            return False, False
    if _LEGACY_SHA256.fullmatch(stored_password):
        calculated = hashlib.sha256(password.encode("utf-8")).hexdigest()
        return hmac.compare_digest(calculated.lower(), stored_password.lower()), True
    # PrintCardData.sql currently seeds the ACCOUNT table with plain test passwords.
    return hmac.compare_digest(password.encode("utf-8"), stored_password.encode("utf-8")), True

def create_account(
    *, username: str, email: str, full_name: str, phone: str | None,
    address: str | None, position: str | None, role: str,
    password: str = "", password_hash: str | None = None,
) -> bool:
    """Create ACCOUNT and its matching role profile in one transaction."""
    canonical_role = _VALID_ROLES.get(role.lower())
    if canonical_role is None:
        raise ValueError("Invalid account role")

    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            duplicate = cursor.execute(
                "SELECT 1 FROM ACCOUNT WHERE email = ? OR username = ?",
                (email, username),
            ).fetchone()
            if duplicate is not None:
                return False

            password_hash = password_hash or generate_password_hash(password, method="scrypt")
            account_row = cursor.execute(
                "INSERT INTO ACCOUNT (username, [password], email, role) "
                "OUTPUT INSERTED.accountID VALUES (?, ?, ?, ?)",
                (username, password_hash, email, canonical_role),
            ).fetchone()
            account_id = int(account_row[0])

            if canonical_role == "Customer":
                cursor.execute(
                    "INSERT INTO CUSTOMER (accountID, fullName, phone, address) "
                    "VALUES (?, ?, ?, ?)",
                    (account_id, full_name, phone, address),
                )
            elif canonical_role in STAFF_ROLES.values():
                cursor.execute(
                    "INSERT INTO EMPLOYEE (accountID, role, fullName, phone, address, position) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (account_id, canonical_role, full_name, phone, address, position or STAFF_NAMES[role.lower()]),
                )
            else:
                cursor.execute(
                    "INSERT INTO ADMIN (accountID, fullName, phone) VALUES (?, ?, ?)",
                    (account_id, full_name, phone),
                )

            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
        finally:
            cursor.close()
    finally:
        connection.close()

def authenticate_account(login_name: str, password: str) -> dict[str, Any] | None:
    """Authenticate an active account and require its matching role profile."""
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            row = cursor.execute(
                "SELECT TOP (1) a.accountID, a.username, a.email, a.[password], a.role, "
                "a.isActive, COALESCE(c.fullName, e.fullName, ad.fullName), "
                "c.customerID, e.employeeID, ad.adminID "
                "FROM ACCOUNT AS a "
                "LEFT JOIN CUSTOMER AS c ON c.accountID = a.accountID "
                "LEFT JOIN EMPLOYEE AS e ON e.accountID = a.accountID "
                "LEFT JOIN ADMIN AS ad ON ad.accountID = a.accountID "
                "WHERE a.email = ? OR a.username = ? "
                "ORDER BY CASE WHEN a.email = ? THEN 0 ELSE 1 END",
                (login_name, login_name, login_name),
            ).fetchone()
            if row is None or not bool(row[5]):
                return None

            canonical_role = str(row[4]).strip()
            role = canonical_role.lower()
            staff_role = role if role in STAFF_ROLES else ""
            if staff_role:
                role = "employee"
            profile_ids = {"customer": row[7], "employee": row[8], "admin": row[9]}
            if role not in profile_ids or profile_ids[role] is None:
                return None

            matches, needs_upgrade = _password_matches(password, str(row[3]))
            if not matches:
                return None
            if needs_upgrade:
                upgraded_hash = generate_password_hash(password, method="scrypt")
                cursor.execute(
                    "UPDATE ACCOUNT SET [password] = ? WHERE accountID = ?",
                    (upgraded_hash, row[0]),
                )
                connection.commit()

            return {
                "account_id": int(row[0]),
                "profile_id": int(profile_ids[role]),
                "username": row[1],
                "email": row[2],
                "full_name": row[6] or row[1],
                "role": role,
                "staff_role": staff_role,
            }
        except Exception:
            connection.rollback()
            raise
        finally:
            cursor.close()
    finally:
        connection.close()

# --- app/auth/otp.py ---
OTP_TTL_MINUTES = 5
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_SECONDS = 60
OTP_MAX_PER_PHONE_HOUR = 5
OTP_MAX_PER_IP_HOUR = 15
_VN_MOBILE = re.compile(r"^0[35789]\d{8}$")


class OtpError(ValueError):
    """Thông báo an toàn để hiển thị cho người dùng."""


def normalize_phone(raw: str) -> str | None:
    digits = re.sub(r"[\s.\-()]", "", raw or "")
    if digits.startswith("+84"):
        digits = "0" + digits[3:]
    return digits if _VN_MOBILE.fullmatch(digits) else None


def send_sms(phone: str, content: str) -> None:
    """SMS_PROVIDER=speedsms gửi thật; console (mặc định) chỉ ghi ra log, dùng khi chạy thử."""
    provider = os.getenv("SMS_PROVIDER", "console").strip().lower()
    if provider == "console":
        current_app.logger.warning("SMS thử nghiệm tới %s: %s", phone, content)
        return
    token = os.getenv("SPEEDSMS_TOKEN", "").strip()
    if provider != "speedsms" or not token:
        raise RuntimeError("Cấu hình SMS_PROVIDER / SPEEDSMS_TOKEN chưa đúng.")
    body = json.dumps({
        "to": [phone], "content": content,
        "sms_type": int(os.getenv("SPEEDSMS_SMS_TYPE", "2")),
        "sender": os.getenv("SPEEDSMS_SENDER", "").strip(),
    }).encode("utf-8")
    auth_header = base64.b64encode(f"{token}:x".encode()).decode()
    request_ = Request(
        "https://api.speedsms.vn/index.php/sms/send", data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Basic {auth_header}"},
    )
    with urlopen(request_, timeout=10) as response:
        result = json.load(response)
    if result.get("status") != "success" or (result.get("data") or {}).get("invalidPhone"):
        raise RuntimeError(f"SpeedSMS từ chối: {result.get('code')} {result.get('message')}")


def _otp_hash(token: str, code: str) -> str:
    key = str(current_app.config["SECRET_KEY"]).encode()
    return hmac.new(key, f"{token}:{code}".encode(), hashlib.sha256).hexdigest()


def _send_code(phone: str, code: str) -> None:
    send_sms(phone, f"PrintCard: ma xac thuc cua ban la {code}, hieu luc {OTP_TTL_MINUTES} phut.")


def _check_quota(cursor: Any, phone: str, ip: str) -> None:
    for column, value, limit in (("phone", phone, OTP_MAX_PER_PHONE_HOUR), ("ip", ip, OTP_MAX_PER_IP_HOUR)):
        used = cursor.execute(
            f"SELECT COALESCE(SUM(sends), 0) FROM PHONE_OTP WITH (UPDLOCK, HOLDLOCK) "
            f"WHERE {column} = ? AND sentAt > DATEADD(HOUR, -1, SYSDATETIME())", (value,),
        ).fetchone()[0]
        if used >= limit:
            raise OtpError("Bạn đã yêu cầu quá nhiều mã. Vui lòng thử lại sau 1 giờ.")


def start_otp(payload: dict[str, Any], ip: str) -> str:
    token = secrets.token_urlsafe(32)
    code = f"{secrets.randbelow(1_000_000):06d}"
    with _cursor(commit=True) as cursor:
        cursor.execute("DELETE FROM PHONE_OTP WHERE sentAt < DATEADD(DAY, -1, SYSDATETIME())")
        _check_quota(cursor, payload["phone"], ip)
        cursor.execute(
            "INSERT INTO PHONE_OTP (token, phone, ip, codeHash, payload, expiresAt) "
            "VALUES (?, ?, ?, ?, ?, DATEADD(MINUTE, ?, SYSDATETIME()))",
            (token, payload["phone"], ip, _otp_hash(token, code),
             json.dumps(payload, ensure_ascii=False), OTP_TTL_MINUTES),
        )
    try:
        _send_code(payload["phone"], code)
    except Exception:
        with _cursor(commit=True) as cursor:
            cursor.execute("DELETE FROM PHONE_OTP WHERE token = ?", (token,))
        raise
    return token


def otp_phone(token: str) -> str | None:
    with _cursor() as cursor:
        row = cursor.execute("SELECT phone FROM PHONE_OTP WHERE token = ?", (token,)).fetchone()
    return str(row[0]) if row else None


def resend_otp(token: str, ip: str) -> None:
    code = f"{secrets.randbelow(1_000_000):06d}"
    with _cursor(commit=True) as cursor:
        row = cursor.execute(
            "SELECT phone, DATEDIFF(SECOND, sentAt, SYSDATETIME()) FROM PHONE_OTP WITH (UPDLOCK, ROWLOCK) "
            "WHERE token = ?", (token,),
        ).fetchone()
        if row is None:
            raise OtpError("Phiên xác thực không còn. Vui lòng đăng ký lại.")
        if row[1] < OTP_RESEND_SECONDS:
            raise OtpError(f"Vui lòng đợi {OTP_RESEND_SECONDS - row[1]} giây rồi gửi lại.")
        _check_quota(cursor, row[0], ip)
        cursor.execute(
            "UPDATE PHONE_OTP SET codeHash = ?, attempts = 0, sends = sends + 1, sentAt = SYSDATETIME(), "
            "expiresAt = DATEADD(MINUTE, ?, SYSDATETIME()) WHERE token = ?",
            (_otp_hash(token, code), OTP_TTL_MINUTES, token),
        )
    _send_code(str(row[0]), code)


def check_otp(token: str, code: str) -> dict[str, Any]:
    """Mỗi lần thử được đếm trong database nên không thể lách bằng cookie cũ."""
    with _cursor(commit=True) as cursor:
        row = cursor.execute(
            "UPDATE PHONE_OTP SET attempts = attempts + 1 OUTPUT INSERTED.codeHash, INSERTED.payload "
            "WHERE token = ? AND attempts < ? AND expiresAt > SYSDATETIME()",
            (token, OTP_MAX_ATTEMPTS),
        ).fetchone()
    if row is None:
        raise OtpError("Mã đã hết hạn hoặc nhập sai quá nhiều lần. Hãy bấm gửi lại mã.")
    if not hmac.compare_digest(str(row[0]).strip(), _otp_hash(token, code)):
        raise OtpError("Mã xác thực không đúng.")
    return json.loads(row[1])


def finish_otp(token: str) -> None:
    """Xóa dữ liệu đăng ký nhưng giữ dòng để vẫn tính giới hạn số SMS."""
    with _cursor(commit=True) as cursor:
        cursor.execute("UPDATE PHONE_OTP SET payload = N'{}', expiresAt = SYSDATETIME() WHERE token = ?", (token,))


def account_exists(email: str, username: str) -> bool:
    with _cursor() as cursor:
        return cursor.execute(
            "SELECT 1 FROM ACCOUNT WHERE email = ? OR username = ?", (email, username)
        ).fetchone() is not None


# --- app/auth/routes.py ---
auth = Blueprint("auth", __name__, url_prefix="/auth")

_EMAIL = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

_USERNAME = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")

# Password policy: 8–128 characters with at least one letter, one digit and one special character.
PASSWORD_RULE_MESSAGE = (
    "Mật khẩu cần từ 8 đến 128 ký tự, gồm ít nhất một chữ cái, một chữ số và một ký tự đặc biệt "
    "(ví dụ: ! @ # $ %)."
)


def password_policy_error(password: str) -> str | None:
    """Return an error message when the password breaks the policy, otherwise None."""
    if not 8 <= len(password) <= 128:
        return PASSWORD_RULE_MESSAGE
    has_letter = any(ch.isalpha() for ch in password)
    has_digit = any(ch in "0123456789" for ch in password)
    has_special = any(not ch.isalnum() and not ch.isspace() for ch in password)
    if not (has_letter and has_digit and has_special):
        return PASSWORD_RULE_MESSAGE
    return None


_ROLE_NAMES = {"customer": "Khách hàng", "employee": "Nhân viên", "admin": "Quản trị viên"}

_ROLE_HOME = {
    "customer": "catalog.index",
    "employee": "auth.employee_home",
    "admin": "auth.admin_home",
}

def _form_value(name: str) -> str:
    return request.form.get(name, "").strip()

def _registration_code_is_valid(role: str, code: str) -> bool:
    if role == "customer":
        return True
    role = "employee" if role in STAFF_ROLES else role
    required_code = current_app.config.get(f"{role.upper()}_REGISTRATION_CODE", "")
    return bool(required_code) and hmac.compare_digest(code.encode("utf-8"), required_code.encode("utf-8"))

def _sign_in(account: dict) -> None:
    session.clear()
    session.permanent = True
    session["account_id"] = account["account_id"]
    session["profile_id"] = account["profile_id"]
    session["username"] = account["username"]
    session["email"] = account["email"]
    session["full_name"] = account["full_name"]
    session["role"] = account["role"]
    session["staff_role"] = account.get("staff_role", "")
    # Preserve the customer keys used by existing customer-only modules.
    if account["role"] == "customer":
        session["customer_email"] = account["email"]
        session["customer_name"] = account["full_name"]

def _redirect_by_role(role: str):
    return redirect(url_for(_ROLE_HOME[role]))

@auth.route("/register", methods=["GET", "POST"])
def register():
    values = {
        "username": _form_value("username"),
        "full_name": _form_value("full_name"),
        "email": _form_value("email").lower(),
        "phone": _form_value("phone"),
        "address": _form_value("address"),
        "position": _form_value("position"),
        "role": _form_value("role").lower() or "customer",
    }
    if request.method == "POST":
        password = request.form.get("password", "")
        confirmation = request.form.get("confirm_password", "")
        registration_code = request.form.get("registration_code", "")
        errors: list[str] = []

        if values["role"] not in {"customer", "admin", *STAFF_ROLES}:
            errors.append("Vai trò đăng ký không hợp lệ.")
        if not _USERNAME.fullmatch(values["username"]):
            errors.append("Tên đăng nhập cần 3–50 ký tự: chữ không dấu, số, dấu chấm, gạch dưới hoặc gạch ngang.")
        if not values["full_name"] or len(values["full_name"]) > 100:
            errors.append("Họ tên là bắt buộc và tối đa 100 ký tự.")
        if len(values["email"]) > 100 or not _EMAIL.fullmatch(values["email"]):
            errors.append("Email không hợp lệ hoặc vượt quá 100 ký tự.")
        phone = normalize_phone(values["phone"])
        if phone is None:
            errors.append("Nhập số di động Việt Nam hợp lệ (ví dụ 0912345678) để nhận mã OTP.")
        address_limit = 255 if values["role"] in STAFF_ROLES else 300
        if len(values["address"]) > address_limit:
            errors.append(f"Địa chỉ tối đa {address_limit} ký tự.")
        if len(values["position"]) > 50:
            errors.append("Chức vụ tối đa 50 ký tự.")
        password_error = password_policy_error(password)
        if password_error:
            errors.append(password_error)
        if password != confirmation:
            errors.append("Mật khẩu xác nhận không khớp.")
        if values["role"] != "customer" and not _registration_code_is_valid(values["role"], registration_code):
            errors.append("Mã đăng ký nội bộ không hợp lệ hoặc chưa được cấu hình.")

        if errors:
            for error in errors:
                flash(error, "error")
            return render_page("auth_register", values=values), 400

        try:
            if account_exists(values["email"], values["username"]):
                flash("Email hoặc tên đăng nhập này đã được sử dụng.", "error")
                return render_page("auth_register", values=values), 409
            session["otp_token"] = start_otp({
                **values, "phone": phone,
                "password_hash": generate_password_hash(password, method="scrypt"),
            }, request.remote_addr or "")
        except OtpError as error:
            flash(str(error), "error")
            return render_page("auth_register", values=values), 429
        except Exception:
            current_app.logger.exception("OTP sending failed")
            flash("Chưa thể gửi mã xác thực. Vui lòng thử lại sau.", "error")
            return render_page("auth_register", values=values), 503
        flash("Đã gửi mã OTP đến số điện thoại của bạn.", "success")
        return redirect(url_for("auth.verify"))

    return render_page("auth_register", values=values)

@auth.route("/verify", methods=["GET", "POST"])
def verify():
    token = session.get("otp_token", "")
    try:
        phone = otp_phone(token) if token else None
        if phone is None:
            flash("Vui lòng đăng ký để nhận mã xác thực.", "info")
            return redirect(url_for("auth.register"))
        if request.method == "POST":
            data = check_otp(token, _form_value("code"))
            created = create_account(
                username=data["username"], email=data["email"], full_name=data["full_name"],
                phone=data["phone"], address=data["address"] or None,
                position=data["position"] or None, role=data["role"],
                password_hash=data["password_hash"],
            )
            finish_otp(token)
            session.pop("otp_token", None)
            if not created:
                flash("Email hoặc tên đăng nhập này đã được sử dụng.", "error")
                return redirect(url_for("auth.register"))
            flash("Xác thực thành công. Bạn có thể đăng nhập.", "success")
            return redirect(url_for("auth.login"))
    except OtpError as error:
        flash(str(error), "error")
    except Exception:
        current_app.logger.exception("OTP verification failed")
        flash("Chưa thể xác thực lúc này. Vui lòng thử lại.", "error")
        return redirect(url_for("auth.register"))
    return render_page("auth_verify", masked_phone=f"{phone[:3]}****{phone[-3:]}")

@auth.post("/verify/resend")
def verify_resend():
    try:
        resend_otp(session.get("otp_token", ""), request.remote_addr or "")
    except OtpError as error:
        flash(str(error), "error")
    except Exception:
        current_app.logger.exception("OTP resend failed")
        flash("Chưa thể gửi lại mã. Vui lòng thử lại sau.", "error")
    else:
        flash("Đã gửi mã mới.", "success")
    return redirect(url_for("auth.verify"))

def _safe_login_destination(candidate: str | None) -> str | None:
    """Accept only a local path or an absolute URL on this same host."""
    if not candidate:
        return None
    candidate = candidate.strip()
    if not candidate or candidate.startswith(("//", "\\\\")):
        return None
    parsed = urlparse(candidate)
    if parsed.scheme or parsed.netloc:
        if parsed.scheme not in {"http", "https"} or parsed.netloc != request.host:
            return None
        path = parsed.path or "/"
    else:
        if not candidate.startswith("/") or candidate.startswith("//"):
            return None
        path = parsed.path or "/"
    if path.startswith("/auth/login") or path.startswith("/auth/register"):
        return None
    return path + (f"?{parsed.query}" if parsed.query else "") + (f"#{parsed.fragment}" if parsed.fragment else "")


@auth.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        login_name = _form_value("login_name")
        password = request.form.get("password", "")
        if not login_name or not password:
            flash("Email/tên đăng nhập và mật khẩu là bắt buộc.", "error")
            return render_page("auth_login", login_name=login_name, next_url=_safe_login_destination(request.form.get("next"))), 400

        try:
            account = authenticate_account(login_name, password)
        except Exception:
            current_app.logger.exception("Account login database operation failed")
            flash("Chưa thể đăng nhập lúc này. Vui lòng thử lại sau.", "error")
            return render_page("auth_login", login_name=login_name, next_url=_safe_login_destination(request.form.get("next"))), 503

        if account is None:
            flash("Thông tin đăng nhập không đúng hoặc tài khoản đã bị khóa.", "error")
            return render_page("auth_login", login_name=login_name, next_url=_safe_login_destination(request.form.get("next"))), 401

        _sign_in(account)
        flash("Đăng nhập thành công.", "success")
        destination = _safe_login_destination(request.form.get("next"))
        return redirect(destination) if destination else _redirect_by_role(account["role"])

    requested_next = _safe_login_destination(request.args.get("next"))
    if not requested_next:
        requested_next = _safe_login_destination(request.referrer)
    return render_page("auth_login", login_name="", next_url=requested_next)

@auth.post("/logout")
def logout():
    session.clear()
    flash("Bạn đã đăng xuất.", "success")
    return redirect(url_for("auth.login"))

@auth.get("/me")
@role_required("customer", "employee", "admin")
def me():
    return {
        "account_id": session["account_id"],
        "profile_id": session["profile_id"],
        "username": session["username"],
        "email": session["email"],
        "full_name": session["full_name"],
        "role": session["role"],
    }

@auth.get("/employee")
@role_required("employee")
def employee_home():
    return render_page("role_dashboard", role_name=STAFF_NAMES.get(session.get("staff_role"), "Nhân viên"), **_dashboard_context("employee"))

@auth.get("/admin")
@role_required("admin")
def admin_home():
    return render_page("role_dashboard", role_name=_ROLE_NAMES["admin"], **_dashboard_context("admin"))

# --- app/catalog/service.py ---
ALLOWED_PRODUCT_NAMES = ("Card visit", "Name tag", "Thiệp mời")
_NORMALIZED_PRODUCT_NAMES = tuple(
    name.strip().lower() for name in ALLOWED_PRODUCT_NAMES
)

# Kích thước in CỐ ĐỊNH cho từng loại sản phẩm. Trình chỉnh sửa luôn dựng khung đúng kích thước này,
# bất kể file SVG mẫu khai báo thế nào. px_per_mm: số pixel của khung thiết kế trên mỗi mm.
PRODUCT_SPECS = {
    "card visit": {"label": "Card visit", "width_mm": 90, "height_mm": 54, "px_per_mm": 10},
    "name tag": {"label": "Name tag dọc", "width_mm": 54, "height_mm": 86, "px_per_mm": 10},
    "thiệp mời": {"label": "Thiệp mời (A5)", "width_mm": 148, "height_mm": 210, "px_per_mm": 6},
}
# Name tag có 2 kiểu: dọc (mặc định, như trên) và ngang. Mẫu nào thuộc kiểu nào được nhận ra từ tỉ lệ file mẫu.
NAME_TAG_LANDSCAPE = {"label": "Name tag ngang", "width_mm": 75, "height_mm": 25, "px_per_mm": 10}
PRINT_DPI = 300      # độ phân giải xuất file in
GOOD_IMAGE_DPI = 300  # ảnh >= mức này: đạt chuẩn
MIN_IMAGE_DPI = 150   # ảnh < mức này: bị chặn (quá mờ); từ 150 đến 300: cảnh báo

def _template_is_landscape(template_content: object, preview_image: object) -> bool | None:
    """True/False from the template's own artwork (SVG viewBox or image size); None when unknown."""
    if isinstance(preview_image, str) and preview_image:
        path = Path(__file__).resolve().parent / "static" / preview_image
        try:
            if path.suffix.lower() == ".svg":
                head = path.read_text(encoding="utf-8", errors="ignore")[:2000]
                box = re.search(r'viewBox="\s*[-\d.]+[\s,]+[-\d.]+[\s,]+([\d.]+)[\s,]+([\d.]+)\s*"', head)
                if box:
                    return float(box.group(1)) > float(box.group(2))
            else:
                with Image.open(path) as image:
                    return image.size[0] > image.size[1]
        except (OSError, ValueError):
            pass
    if isinstance(template_content, dict):
        match = re.match(r"^(\d+(?:\.\d+)?)x(\d+(?:\.\d+)?)mm$", str(template_content.get("size", "")), re.I)
        if match:
            return float(match.group(1)) > float(match.group(2))
    return None

def product_spec(product_name: object, template_content: object = None,
                 preview_image: object = None) -> dict[str, Any] | None:
    """Fixed print size for a product type; Name tag is portrait or landscape depending on the template."""
    key = " ".join(unicodedata.normalize("NFC", str(product_name or "")).lower().split())
    spec = PRODUCT_SPECS.get(key)
    if spec is None:
        return None
    if key == "name tag" and _template_is_landscape(template_content, preview_image):
        spec = NAME_TAG_LANDSCAPE
    return {**spec, "print_dpi": PRINT_DPI, "good_dpi": GOOD_IMAGE_DPI, "min_dpi": MIN_IMAGE_DPI}

PAGE_SIZE = 12

_PREVIEW_STEM_RE = re.compile(r"^[A-Za-z0-9_-]+$")

def _preview_image_path(image_url: str | None) -> str | None:
    """Map a database template URL to an existing local static image safely."""
    if not image_url or not image_url.startswith("/img/templates/"):
        return None
    image_path = PurePosixPath(image_url)
    stem = image_path.stem
    if not _PREVIEW_STEM_RE.fullmatch(stem):
        return None

    allowed_extensions = {".jpg", ".jpeg", ".png", ".webp", ".svg"}
    requested_extension = image_path.suffix.lower()
    if requested_extension not in allowed_extensions:
        return None
    extensions = [requested_extension]
    extensions.extend(ext for ext in (".png", ".jpg", ".jpeg", ".webp", ".svg") if ext not in extensions)
    asset_root = Path(__file__).resolve().parent / "static" / "img" / "templates"
    for extension in extensions:
        if (asset_root / f"{stem}{extension}").is_file():
            return f"img/templates/{stem}{extension}"
    return None

def _preview_image_version(preview_image: str | None) -> int:
    if not preview_image:
        return 0
    asset_path = Path(__file__).resolve().parent / "static" / preview_image
    try:
        return asset_path.stat().st_mtime_ns
    except OSError:
        return 0

def _base_filters(category_name: str | None, search: str) -> tuple[str, list[Any]]:
    product_key = "LOWER(LTRIM(RTRIM(p.productName)))"
    clauses = [f"{product_key} IN (?, ?, ?)", "t.isActive = 1"]
    params: list[Any] = list(_NORMALIZED_PRODUCT_NAMES)
    if category_name:
        clauses.append(f"{product_key} = ?")
        params.append(category_name.lower())
    if search:
        clauses.append("(t.designName LIKE ? OR t.info LIKE ?)")
        pattern = f"%{search}%"
        params.extend((pattern, pattern))
    return " AND ".join(clauses), params

def list_product_types() -> list[dict[str, Any]]:
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            rows = cursor.execute(
                "SELECT MIN(productID), MIN(productName), MIN(info) "
                "FROM PRODUCT_TYPE "
                "WHERE LOWER(LTRIM(RTRIM(productName))) IN (?, ?, ?) "
                "GROUP BY LOWER(LTRIM(RTRIM(productName))) "
                "ORDER BY MIN(productID)",
                _NORMALIZED_PRODUCT_NAMES,
            ).fetchall()
            return [
                {"id": str(row[1]).strip(), "name": str(row[1]).strip(), "info": row[2]}
                for row in rows
            ]
        finally:
            cursor.close()
    finally:
        connection.close()

def count_templates(category_name: str | None, search: str) -> int:
    where_sql, params = _base_filters(category_name, search)
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            row = cursor.execute(
                "SELECT COUNT(*) FROM ("
                "SELECT LOWER(LTRIM(RTRIM(p.productName))) AS product_key, "
                "LOWER(LTRIM(RTRIM(t.designName))) AS template_key "
                "FROM TEMPLATE AS t "
                "JOIN PRODUCT_TYPE AS p ON p.productID = t.productID "
                f"WHERE {where_sql} "
                "GROUP BY LOWER(LTRIM(RTRIM(p.productName))), "
                "LOWER(LTRIM(RTRIM(t.designName)))"
                ") AS unique_templates",
                params,
            ).fetchone()
            return int(row[0])
        finally:
            cursor.close()
    finally:
        connection.close()

def list_templates(
    category_name: str | None, search: str, page: int
) -> list[dict[str, Any]]:
    where_sql, params = _base_filters(category_name, search)
    params.extend(((page - 1) * PAGE_SIZE, PAGE_SIZE))
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            rows = cursor.execute(
                "SELECT designID, designName, imageUrl, basePrice, info, productID, productName "
                "FROM ("
                "SELECT t.designID, t.designName, t.imageUrl, t.basePrice, t.info, "
                "p.productID, p.productName, "
                "ROW_NUMBER() OVER ("
                "PARTITION BY LOWER(LTRIM(RTRIM(p.productName))), "
                "LOWER(LTRIM(RTRIM(t.designName))) "
                "ORDER BY t.designID) AS duplicate_number "
                "FROM TEMPLATE AS t "
                "JOIN PRODUCT_TYPE AS p ON p.productID = t.productID "
                f"WHERE {where_sql}"
                ") AS ranked_templates "
                "WHERE duplicate_number = 1 "
                "ORDER BY designName, designID "
                "OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
                params,
            ).fetchall()
            result = []
            for row in rows:
                preview_image = _preview_image_path(row[2])
                result.append({
                    "id": row[0], "name": row[1], "image_url": row[2],
                    "preview_image": preview_image,
                    "preview_version": _preview_image_version(preview_image),
                    "base_price": row[3], "info": row[4],
                    "product_id": row[5], "product_name": row[6],
                })
            return result
        finally:
            cursor.close()
    finally:
        connection.close()

def get_template(template_id: int) -> dict[str, Any] | None:
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            row = cursor.execute(
                "SELECT t.designID, t.designName, t.imageUrl, t.content, "
                "t.basePrice, t.info, p.productID, p.productName "
                "FROM TEMPLATE AS t "
                "JOIN PRODUCT_TYPE AS p ON p.productID = t.productID "
                "WHERE t.designID = ? AND t.isActive = 1 "
                "AND LOWER(LTRIM(RTRIM(p.productName))) IN (?, ?, ?)",
                (template_id, *_NORMALIZED_PRODUCT_NAMES),
            ).fetchone()
            if row is None:
                return None
            preview_image = _preview_image_path(row[2])
            return {
                "id": row[0], "name": row[1], "image_url": row[2],
                "preview_image": preview_image,
                "preview_version": _preview_image_version(preview_image),
                "content": row[3], "base_price": row[4], "info": row[5],
                "product_id": row[6], "product_name": row[7],
            }
        finally:
            cursor.close()
    finally:
        connection.close()

def rating_summaries(template_ids: list[int]) -> dict[int, dict[str, Any]]:
    """Điểm trung bình theo mẫu; lỗi truy vấn thì trang danh mục vẫn hiển thị."""
    if not template_ids:
        return {}
    marks = ", ".join("?" for _ in template_ids)
    try:
        with _cursor() as cursor:
            rows = cursor.execute(
                "SELECT cd.templateID, COUNT(*), AVG((r.design + r.quality) / 2.0), "
                "AVG(CAST(r.design AS FLOAT)), AVG(CAST(r.quality AS FLOAT)) "
                "FROM REVIEW AS r JOIN ORDER_DETAILS AS d ON d.orderDetailsID = r.orderDetailsID "
                "JOIN CUSTOM_DESIGN AS cd ON cd.designID = d.designID "
                f"WHERE cd.templateID IN ({marks}) GROUP BY cd.templateID",
                template_ids,
            ).fetchall()
    except Exception:
        current_app.logger.exception("Rating summary query failed")
        return {}
    return {int(r[0]): {"count": int(r[1]), "average": float(r[2]),
                        "design": float(r[3]), "quality": float(r[4])} for r in rows}


def _short_name(full_name: str | None) -> str:
    """Ẩn bớt họ tên khi hiển thị công khai: 'Nguyễn Văn An' -> 'An N.'"""
    words = (full_name or "").split()
    if not words:
        return "Khách hàng"
    return f"{words[-1]} {words[0][0]}." if len(words) > 1 else words[0]


def template_reviews(template_id: int) -> list[dict[str, Any]]:
    try:
        with _cursor() as cursor:
            rows = cursor.execute(
                "SELECT TOP (50) c.fullName, r.design, r.quality, r.comment, r.createdAt "
                "FROM REVIEW AS r JOIN ORDER_DETAILS AS d ON d.orderDetailsID = r.orderDetailsID "
                "JOIN CUSTOM_DESIGN AS cd ON cd.designID = d.designID "
                "JOIN CUSTOMER AS c ON c.customerID = r.customerID "
                "WHERE cd.templateID = ? ORDER BY r.createdAt DESC, d.orderDetailsID DESC",
                (template_id,),
            ).fetchall()
    except Exception:
        current_app.logger.exception("Template review query failed")
        return []
    return [{"name": _short_name(r[0]), "design": int(r[1]), "quality": int(r[2]),
             "comment": r[3] or "", "date": r[4]} for r in rows]


def reviewable_order(customer_id: int, template_id: int) -> int | None:
    """Đơn đã giao có chứa mẫu này mà khách chưa đánh giá."""
    try:
        with _cursor() as cursor:
            row = cursor.execute(
                "SELECT TOP (1) o.orderID FROM [ORDER] AS o "
                "JOIN ORDER_DETAILS AS d ON d.orderID = o.orderID "
                "JOIN CUSTOM_DESIGN AS cd ON cd.designID = d.designID "
                "LEFT JOIN REVIEW AS r ON r.orderDetailsID = d.orderDetailsID "
                "WHERE o.customerID = ? AND cd.templateID = ? AND o.state = 'Delivered' "
                "AND r.orderDetailsID IS NULL ORDER BY o.orderDate DESC",
                (customer_id, template_id),
            ).fetchone()
    except Exception:
        current_app.logger.exception("Reviewable order query failed")
        return None
    return int(row[0]) if row else None


# --- app/catalog/routes.py ---
catalog = Blueprint("catalog", __name__, url_prefix="/catalog")

def _category_filter(raw_value: str | None) -> str | None:
    if not raw_value:
        return None
    value = raw_value.strip().casefold()
    for name in ALLOWED_PRODUCT_NAMES:
        if value == name.casefold():
            return name
    abort(404)

@catalog.get("/")
def index():
    search = request.args.get("q", "").strip()[:100]
    try:
        categories = list_product_types()
    except Exception:
        current_app.logger.exception("Catalog category query failed")
        return render_page("catalog_error"), 503

    selected_category = _category_filter(request.args.get("category"))
    category_names = {item["name"].casefold() for item in categories}
    if selected_category and selected_category.casefold() not in category_names:
        abort(404)

    try:
        total = count_templates(selected_category, search)
        pages = max(1, ceil(total / PAGE_SIZE))
        try:
            page = max(1, int(request.args.get("page", "1")))
        except ValueError:
            page = 1
        page = min(page, pages)
        templates = list_templates(selected_category, search, page) if total else []
    except Exception:
        current_app.logger.exception("Catalog template query failed")
        return render_page("catalog_error"), 503

    return render_page(
        "catalog_index",
        categories=categories,
        selected_category=selected_category,
        search=search,
        templates=templates,
        ratings=rating_summaries([t["id"] for t in templates]),
        page_number=page,
        pages=pages,
        total=total,
    )

@catalog.get("/templates/<int:template_id>")
def template_detail(template_id: int):
    try:
        item = get_template(template_id)
    except Exception:
        current_app.logger.exception("Template detail query failed")
        return render_page("catalog_error"), 503
    if item is None:
        abort(404)
    to_review = (reviewable_order(session["profile_id"], template_id)
                 if session.get("role") == "customer" else None)
    return render_page(
        "catalog_detail", item=item, rating=rating_summaries([template_id]).get(template_id),
        reviews=template_reviews(template_id), to_review=to_review,
    )

# --- app/account/service.py ---
# One profile + password flow shared by customers, employees and admins.
_PROFILE_QUERIES = {
    "customer": (
        "SELECT a.username, a.email, p.fullName, p.phone, p.address, CAST(NULL AS nvarchar(50)) "
        "FROM CUSTOMER AS p JOIN ACCOUNT AS a ON a.accountID = p.accountID WHERE p.customerID = ?"
    ),
    "employee": (
        "SELECT a.username, a.email, p.fullName, p.phone, p.address, p.position "
        "FROM EMPLOYEE AS p JOIN ACCOUNT AS a ON a.accountID = p.accountID WHERE p.employeeID = ?"
    ),
    "admin": (
        "SELECT a.username, a.email, p.fullName, p.phone, CAST(NULL AS nvarchar(300)), CAST(NULL AS nvarchar(50)) "
        "FROM ADMIN AS p JOIN ACCOUNT AS a ON a.accountID = p.accountID WHERE p.adminID = ?"
    ),
}

_PROFILE_UPDATES = {
    "customer": "UPDATE CUSTOMER SET fullName = ?, phone = ?, address = ? WHERE customerID = ?",
    "employee": "UPDATE EMPLOYEE SET fullName = ?, phone = ?, address = ? WHERE employeeID = ?",
}

_ADDRESS_LIMITS = {"customer": 300, "employee": 255}


def get_profile(role: str, profile_id: int) -> dict[str, Any] | None:
    query = _PROFILE_QUERIES.get(role)
    if query is None:
        return None
    with _cursor() as cursor:
        row = cursor.execute(query, (profile_id,)).fetchone()
    if row is None:
        return None
    return {
        "role": role, "username": row[0], "email": row[1], "full_name": row[2] or "",
        "phone": row[3] or "", "address": row[4] or "", "position": row[5] or "",
    }


def update_profile(
    role: str, profile_id: int, *, full_name: str, phone: str | None, address: str | None
) -> None:
    """Self-service edit. Email, username and position stay read-only (position grants staff rights)."""
    with _cursor(commit=True) as cursor:
        if role == "admin":
            cursor.execute(
                "UPDATE ADMIN SET fullName = ?, phone = ? WHERE adminID = ?",
                (full_name, phone, profile_id),
            )
        else:
            cursor.execute(_PROFILE_UPDATES[role], (full_name, phone, address, profile_id))
        if cursor.rowcount != 1:
            raise LookupError("Profile not found")


def change_password(account_id: int, current_password: str, new_password: str) -> bool:
    """Return False when the current password is wrong; raise LookupError for a missing/locked account."""
    with _cursor(commit=True) as cursor:
        row = cursor.execute(
            "SELECT [password] FROM ACCOUNT WITH (UPDLOCK, ROWLOCK) WHERE accountID = ? AND isActive = 1",
            (account_id,),
        ).fetchone()
        if row is None:
            raise LookupError("Account not found")
        matches, _ = _password_matches(current_password, str(row[0]))
        if not matches:
            return False
        cursor.execute(
            "UPDATE ACCOUNT SET [password] = ? WHERE accountID = ?",
            (generate_password_hash(new_password, method="scrypt"), account_id),
        )
    return True


# --- app/account/routes.py ---
account_bp = Blueprint("account", __name__, url_prefix="/account")


def _profile_unavailable():
    session.clear()
    flash("Không tìm thấy tài khoản. Vui lòng đăng nhập lại.", "error")
    return redirect(url_for("auth.login"))


@account_bp.route("/profile", methods=["GET", "POST"])
@role_required("customer", "employee", "admin")
def profile():
    role = str(session["role"]).lower()
    profile_id = session["profile_id"]
    try:
        current = get_profile(role, profile_id)
    except Exception:
        current_app.logger.exception("Profile query failed")
        return render_page("catalog_error"), 503
    if current is None:
        return _profile_unavailable()

    if request.method == "POST":
        values = {
            "full_name": request.form.get("full_name", "").strip(),
            "phone": request.form.get("phone", "").strip(),
            "address": "" if role == "admin" else request.form.get("address", "").strip(),
        }
        errors = []
        if not values["full_name"] or len(values["full_name"]) > 100:
            errors.append("Họ tên là bắt buộc và tối đa 100 ký tự.")
        if len(values["phone"]) > 15:
            errors.append("Số điện thoại tối đa 15 ký tự.")
        if role == "employee" and not values["phone"]:
            errors.append("Số điện thoại là bắt buộc với tài khoản nhân viên.")
        limit = _ADDRESS_LIMITS.get(role)
        if limit and len(values["address"]) > limit:
            errors.append(f"Địa chỉ tối đa {limit} ký tự.")
        if errors:
            for error in errors:
                flash(error, "error")
            return render_page("account_profile", profile={**current, **values}, role_name=_ROLE_NAMES[role]), 400
        try:
            update_profile(
                role, profile_id, full_name=values["full_name"],
                phone=values["phone"] or None, address=values["address"] or None,
            )
        except LookupError:
            return _profile_unavailable()
        except Exception:
            current_app.logger.exception("Profile update failed")
            flash("Chưa thể lưu hồ sơ. Vui lòng thử lại sau.", "error")
            return render_page("account_profile", profile={**current, **values}, role_name=_ROLE_NAMES[role]), 503
        session["full_name"] = values["full_name"]
        if role == "customer":
            session["customer_name"] = values["full_name"]
        flash("Đã cập nhật hồ sơ.", "success")
        return redirect(url_for("account.profile"))

    return render_page("account_profile", profile=current, role_name=_ROLE_NAMES[role])


@account_bp.route("/password", methods=["GET", "POST"])
@role_required("customer", "employee", "admin")
def password():
    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirmation = request.form.get("confirm_password", "")
        errors = []
        if not current_password:
            errors.append("Vui lòng nhập mật khẩu hiện tại.")
        new_password_error = password_policy_error(new_password)
        if new_password_error:
            errors.append(new_password_error)
        elif new_password != confirmation:
            errors.append("Mật khẩu xác nhận không khớp.")
        elif current_password and new_password == current_password:
            errors.append("Mật khẩu mới phải khác mật khẩu hiện tại.")
        if errors:
            for error in errors:
                flash(error, "error")
            return render_page("account_password"), 400
        try:
            changed = change_password(session["account_id"], current_password, new_password)
        except LookupError:
            return _profile_unavailable()
        except Exception:
            current_app.logger.exception("Password change failed")
            flash("Chưa thể đổi mật khẩu. Vui lòng thử lại sau.", "error")
            return render_page("account_password"), 503
        if not changed:
            flash("Mật khẩu hiện tại không đúng.", "error")
            return render_page("account_password"), 400
        flash("Đã đổi mật khẩu.", "success")
        return redirect(url_for("account.profile"))
    return render_page("account_password")


# --- app/designs/service.py ---
def create_design(template_id: int, customer_id: int, content: dict[str, Any]) -> int:
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            row = cursor.execute(
                "INSERT INTO CUSTOM_DESIGN (content, imageUrl, templateID, customerID) "
                "OUTPUT INSERTED.designID VALUES (?, NULL, ?, ?)",
                (json.dumps(content, ensure_ascii=False, separators=(",", ":")), template_id, customer_id),
            ).fetchone()
            connection.commit()
            return int(row[0])
        except Exception:
            connection.rollback()
            raise
        finally:
            cursor.close()
    finally:
        connection.close()

_DESIGN_IMAGE_RE = re.compile(r"^/img/custom/cd\d+\.png$")

_DESIGN_IMAGE_DIR = Path(__file__).resolve().parent / "static" / "img" / "custom"

_MAX_IMAGE_BYTES = 8_000_000  # PNG xuất ở 300 DPI

_PNG_PREFIX = "data:image/png;base64,"

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

def design_image_info(design_id: int, image_url: str | None) -> tuple[str | None, int]:
    """Return (static path, cache version) of a saved customer design image, if present."""
    if not image_url or not _DESIGN_IMAGE_RE.fullmatch(image_url):
        return None, 0
    try:
        version = (_DESIGN_IMAGE_DIR / f"cd{int(design_id)}.png").stat().st_mtime_ns
    except OSError:
        return None, 0
    return f"img/custom/cd{int(design_id)}.png", version

def design_thumbnail(
    design_id: int, custom_url: str | None, template_url: str | None
) -> tuple[str | None, int]:
    """Prefer the customer's rendered design; fall back to the template preview."""
    path, version = design_image_info(design_id, custom_url)
    if path:
        return path, version
    fallback = _preview_image_path(template_url)
    return fallback, _preview_image_version(fallback)

def decode_design_png(data_url: object) -> bytes | None:
    """Validate and decode a PNG data URL exported from the editor canvas."""
    if not isinstance(data_url, str) or not data_url.startswith(_PNG_PREFIX):
        return None
    if len(data_url) > _MAX_IMAGE_BYTES * 4 // 3 + 100:
        return None
    try:
        raw = base64.b64decode(data_url[len(_PNG_PREFIX):], validate=True)
    except ValueError:
        return None
    if len(raw) > _MAX_IMAGE_BYTES or not raw.startswith(_PNG_SIGNATURE):
        return None
    return raw

def save_design_image(design_id: int, customer_id: int, png: bytes) -> None:
    """Write the rendered design PNG and record its URL in CUSTOM_DESIGN.imageUrl."""
    _DESIGN_IMAGE_DIR.mkdir(parents=True, exist_ok=True)
    target = _DESIGN_IMAGE_DIR / f"cd{int(design_id)}.png"
    temporary = target.with_suffix(".tmp")
    temporary.write_bytes(png)
    temporary.replace(target)
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            cursor.execute(
                "UPDATE CUSTOM_DESIGN SET imageUrl = ? WHERE designID = ? AND customerID = ?",
                (f"/img/custom/cd{int(design_id)}.png", design_id, customer_id),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            cursor.close()
    finally:
        connection.close()

def update_design(design_id: int, customer_id: int, content: dict[str, Any]) -> bool:
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            cursor.execute(
                "UPDATE CUSTOM_DESIGN SET content = ? "
                "WHERE designID = ? AND customerID = ?",
                (json.dumps(content, ensure_ascii=False, separators=(",", ":")), design_id, customer_id),
            )
            changed = cursor.rowcount == 1
            if changed:
                connection.commit()
            else:
                connection.rollback()
            return changed
        except Exception:
            connection.rollback()
            raise
        finally:
            cursor.close()
    finally:
        connection.close()

def get_design(design_id: int, customer_id: int) -> dict[str, Any] | None:
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            row = cursor.execute(
                "SELECT cd.designID, cd.templateID, cd.content, t.designName, p.productName, t.content, t.imageUrl "
                "FROM CUSTOM_DESIGN AS cd "
                "JOIN TEMPLATE AS t ON t.designID = cd.templateID "
                "JOIN PRODUCT_TYPE AS p ON p.productID = t.productID "
                "WHERE cd.designID = ? AND cd.customerID = ?",
                (design_id, customer_id),
            ).fetchone()
            if row is None:
                return None
            preview_image = _preview_image_path(row[6])
            return {
                "id": row[0], "template_id": row[1],
                "content": json.loads(row[2]) if row[2] else {"version": 1, "elements": []},
                "template_name": row[3], "product_name": row[4],
                "template_content": json.loads(row[5]) if row[5] else {},
                "preview_image": preview_image,
                "preview_version": _preview_image_version(preview_image),
            }
        finally:
            cursor.close()
    finally:
        connection.close()

def list_designs(customer_id: int) -> list[dict[str, Any]]:
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            rows = cursor.execute(
                "SELECT cd.designID, t.designName, p.productName, cd.imageUrl, t.imageUrl "
                "FROM CUSTOM_DESIGN AS cd "
                "JOIN TEMPLATE AS t ON t.designID = cd.templateID "
                "JOIN PRODUCT_TYPE AS p ON p.productID = t.productID "
                "WHERE cd.customerID = ? ORDER BY cd.designID DESC",
                (customer_id,),
            ).fetchall()
            result = []
            for row in rows:
                image, version = design_thumbnail(row[0], row[3], row[4])
                result.append({
                    "id": row[0], "template_name": row[1], "product_name": row[2],
                    "image": image, "image_version": version,
                })
            return result
        finally:
            cursor.close()
    finally:
        connection.close()

# --- app/designs/routes.py ---
designs = Blueprint("designs", __name__, url_prefix="/designs")

_COLOR = re.compile(r"^#[0-9a-fA-F]{6}$")

_MAX_ELEMENTS = 30

_MAX_TEXT = 500

_MAX_UPLOAD_BYTES = 11_000_000

_FONTS = {"Arial", "Georgia", "Courier New", "Times New Roman", "Verdana", "Tahoma", "Trebuchet MS"}

_ALIGNS = {"left", "center", "right"}

_ORIGINS_Y = {"top", "center", "bottom"}

def _num(value: object, low: float, high: float) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and low <= value <= high

class DesignValidationError(ValueError):
    """Lỗi dữ liệu thiết kế kèm thông báo hiển thị cho khách."""

_UPLOAD_DIR = Path(__file__).resolve().parent / "static" / "img" / "uploads"

_UPLOAD_SRC = re.compile(r"^/img/uploads/(u(\d+)_[0-9a-f]{32}\.(?:png|jpg))$")

_MAX_IMAGES = 10

_MAX_IMAGE_UPLOAD_BYTES = 5_000_000

_MIN_IMAGE_LONG_SIDE = 300

def _validated_image(item: dict, customer_id: int | None, spec: dict | None, width: float, height: float) -> dict | None:
    """Validate one uploaded-image object (must belong to this customer and be sharp enough)."""
    src = item.get("src")
    match = _UPLOAD_SRC.fullmatch(src) if isinstance(src, str) else None
    if not match or customer_id is None or int(match.group(2)) != int(customer_id):
        return None
    left, top = item.get("left"), item.get("top")
    if not _num(left, -width, 2 * width) or not _num(top, -height, 2 * height):
        return None
    scale_x, scale_y = item.get("scaleX", 1), item.get("scaleY", 1)
    angle = item.get("angle", 0)
    if not _num(scale_x, 0.01, 50) or not _num(scale_y, 0.01, 50) or not _num(angle, 0, 360):
        return None
    try:
        with Image.open(_UPLOAD_DIR / match.group(1)) as image:
            native_w, native_h = image.size
    except (OSError, ValueError):
        raise DesignValidationError("Một ảnh đã tải lên không còn tồn tại. Hãy xóa ảnh đó và tải lại.")
    if spec:
        dpi = 25.4 * spec["px_per_mm"] / max(scale_x, scale_y)
        if dpi < MIN_IMAGE_DPI - 0.5:
            raise DesignValidationError(
                f"Có ảnh quá mờ để in ({int(dpi)} DPI, cần tối thiểu {MIN_IMAGE_DPI} DPI). "
                "Hãy thu nhỏ ảnh hoặc dùng ảnh có độ phân giải cao hơn.")
    return {
        "type": "image", "src": src, "left": float(left), "top": float(top),
        "scaleX": float(scale_x), "scaleY": float(scale_y), "angle": float(angle),
        "width": int(native_w), "height": int(native_h),
    }

def _validated_content(payload: object, template_content: object,
                       customer_id: int | None = None, spec: dict | None = None) -> dict | None:
    """Validate the Fabric.js objects sent by the editor (whitelisted properties only): text and uploaded images."""
    if not isinstance(payload, dict):
        return None
    canvas = payload.get("canvas")
    objects = payload.get("objects")
    if not isinstance(canvas, dict) or not isinstance(objects, list) or len(objects) > _MAX_ELEMENTS:
        return None
    width, height = canvas.get("width"), canvas.get("height")
    if not _num(width, 50, 2000) or not _num(height, 50, 2000):
        return None
    if spec and (abs(width - spec["width_mm"] * spec["px_per_mm"]) > 1
                 or abs(height - spec["height_mm"] * spec["px_per_mm"]) > 1):
        raise DesignValidationError("Kích thước khung thiết kế không đúng với loại sản phẩm. Hãy tải lại trang.")
    clean = []
    image_count = 0
    for item in objects:
        if not isinstance(item, dict):
            return None
        if item.get("type") == "image":
            image_count += 1
            image = _validated_image(item, customer_id, spec, width, height) if image_count <= _MAX_IMAGES else None
            if image is None:
                return None
            clean.append(image)
            continue
        text = item.get("text")
        if not isinstance(text, str) or not text.strip() or len(text) > _MAX_TEXT:
            return None
        left, top = item.get("left"), item.get("top")
        if not _num(left, -width, 2 * width) or not _num(top, -height, 2 * height):
            return None
        font_size = item.get("fontSize")
        if not _num(font_size, 8, 200):
            return None
        fill = item.get("fill")
        if not isinstance(fill, str) or not _COLOR.fullmatch(fill):
            return None
        family = item.get("fontFamily", "Arial")
        weight, style = item.get("fontWeight", "normal"), item.get("fontStyle", "normal")
        text_align, origin_x = item.get("textAlign", "left"), item.get("originX", "left")
        origin_y = item.get("originY", "top")
        if family not in _FONTS or weight not in {"normal", "bold"} or style not in {"normal", "italic"}:
            return None
        if text_align not in _ALIGNS or origin_x not in _ALIGNS or origin_y not in _ORIGINS_Y:
            return None
        angle, scale_x, scale_y = item.get("angle", 0), item.get("scaleX", 1), item.get("scaleY", 1)
        spacing = item.get("charSpacing", 0)
        if not _num(angle, 0, 360) or not _num(scale_x, 0.05, 20) or not _num(scale_y, 0.05, 20):
            return None
        if not _num(spacing, -200, 3000):
            return None
        clean.append({
            "text": text, "left": float(left), "top": float(top), "originX": origin_x,
            "originY": origin_y, "fontSize": float(font_size), "fill": fill,
            "fontFamily": family, "fontWeight": weight, "fontStyle": style,
            "textAlign": text_align, "angle": float(angle), "scaleX": float(scale_x),
            "scaleY": float(scale_y), "charSpacing": float(spacing),
        })
    if not isinstance(template_content, dict):
        template_content = {}
    return {
        "version": 2, "template": template_content,
        "canvas": {"width": int(width), "height": int(height)}, "objects": clean,
    }

def _editor_objects(content: dict) -> list:
    """Saved text objects: Fabric (v2) or the legacy normalised 'elements' (v1)."""
    if content.get("version") == 2 and isinstance(content.get("objects"), list):
        return content["objects"]
    legacy = content.get("elements")
    return legacy if isinstance(legacy, list) else []

def _template(template_id: int):
    try:
        item = get_template(template_id)
    except Exception:
        current_app.logger.exception("Design template query failed")
        return None
    return item

@designs.get("/mine")
@role_required("customer")
def mine():
    try:
        items = list_designs(session["profile_id"])
    except Exception:
        current_app.logger.exception("Customer designs query failed")
        return render_page("catalog_error"), 503
    return render_page("designs_mine", designs=items)

@designs.get("/new/<int:template_id>")
@role_required("customer")
def new(template_id: int):
    item = _template(template_id)
    if item is None:
        abort(404)
    try:
        template_content = json.loads(item["content"]) if item["content"] else {}
    except (TypeError, json.JSONDecodeError):
        template_content = {}
    return render_page(
        "designs_editor", item=item, design_id=None, spec=product_spec(item["product_name"], template_content, item.get("preview_image")),
        elements=[], saved_canvas=None, template_content=template_content,
        background=item.get("preview_image"), background_version=item.get("preview_version", 0),
    )

@designs.post("/upload-image")
@role_required("customer")
def upload_image():
    """Receive a logo / photo, check format, size and resolution, then store a clean re-encoded copy."""
    file = request.files.get("image")
    if file is None or not file.filename:
        return jsonify(error="Vui lòng chọn một tệp ảnh."), 400
    raw = file.read(_MAX_IMAGE_UPLOAD_BYTES + 1)
    if len(raw) > _MAX_IMAGE_UPLOAD_BYTES:
        return jsonify(error="Ảnh vượt quá 5 MB. Vui lòng chọn ảnh nhỏ hơn."), 413
    Image.MAX_IMAGE_PIXELS = 40_000_000  # chặn ảnh "bom giải nén"
    try:
        with Image.open(io.BytesIO(raw)) as source:
            image_format = source.format
            if image_format not in {"PNG", "JPEG"}:
                return jsonify(error="Chỉ chấp nhận ảnh PNG hoặc JPG."), 400
            source.load()  # giải mã toàn bộ để chắc chắn tệp không hỏng
            image = ImageOps.exif_transpose(source)
            width, height = image.size
            if max(width, height) < _MIN_IMAGE_LONG_SIDE:
                return jsonify(error=(
                    f"Ảnh quá nhỏ ({width}×{height} px) nên sẽ bị mờ khi in. "
                    f"Cần cạnh dài tối thiểu {_MIN_IMAGE_LONG_SIDE} px.")), 400
            _UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
            extension = "png" if image_format == "PNG" else "jpg"
            name = f"u{int(session['profile_id'])}_{uuid.uuid4().hex}.{extension}"
            if extension == "png":
                if image.mode not in {"RGB", "RGBA", "L"}:
                    image = image.convert("RGBA")
                image.save(_UPLOAD_DIR / name, "PNG", optimize=True)
            else:
                image.convert("RGB").save(_UPLOAD_DIR / name, "JPEG", quality=95, subsampling=0)
    except (OSError, ValueError, Image.DecompressionBombError):
        return jsonify(error="Tệp ảnh không hợp lệ hoặc bị hỏng."), 400
    return jsonify(src=f"/img/uploads/{name}", width=width, height=height), 201

def _request_image(payload: object) -> tuple[bool, bytes | None]:
    """Return (valid, png). A missing image is allowed; a malformed one is not."""
    if not isinstance(payload, dict) or payload.get("image") in (None, ""):
        return True, None
    png = decode_design_png(payload["image"])
    return png is not None, png

def _store_image(design_id: int, png: bytes | None) -> None:
    if png is None:
        return
    try:
        save_design_image(design_id, session["profile_id"], png)
    except Exception:
        current_app.logger.exception("Custom design image save failed")

@designs.post("/new/<int:template_id>")
@role_required("customer")
def save_new(template_id: int):
    if request.content_length and request.content_length > _MAX_UPLOAD_BYTES:
        return jsonify(error="Nội dung thiết kế vượt giới hạn."), 413
    item = _template(template_id)
    if item is None:
        abort(404)
    try:
        template_content = json.loads(item["content"]) if item["content"] else {}
    except (TypeError, json.JSONDecodeError):
        template_content = {}
    payload = request.get_json(silent=True)
    try:
        content = _validated_content(payload, template_content, session["profile_id"],
                                     product_spec(item["product_name"], template_content, item.get("preview_image")))
    except DesignValidationError as error:
        return jsonify(error=str(error)), 400
    image_ok, png = _request_image(payload)
    if content is None or not image_ok:
        return jsonify(error="Dữ liệu thiết kế không hợp lệ."), 400
    try:
        design_id = create_design(template_id, session["profile_id"], content)
    except Exception:
        current_app.logger.exception("Custom design save failed")
        return jsonify(error="Chưa thể lưu thiết kế. Vui lòng thử lại."), 503
    _store_image(design_id, png)
    return jsonify(id=design_id, redirect=f"/designs/{design_id}/edit"), 201

@designs.get("/<int:design_id>/edit")
@role_required("customer")
def edit(design_id: int):
    try:
        item = get_design(design_id, session["profile_id"])
    except Exception:
        current_app.logger.exception("Custom design query failed")
        return render_page("catalog_error"), 503
    if item is None:
        abort(404)
    return render_page(
        "designs_editor", item={"id": item["template_id"], "name": item["template_name"], "product_name": item["product_name"]},
        design_id=item["id"], spec=product_spec(item["product_name"], item.get("template_content"), item.get("preview_image")), elements=_editor_objects(item["content"]),
        saved_canvas=item["content"].get("canvas") if isinstance(item["content"].get("canvas"), dict) else None,
        template_content=item.get("template_content", {}),
        background=item.get("preview_image"), background_version=item.get("preview_version", 0),
    )

@designs.post("/<int:design_id>/edit")
@role_required("customer")
def save_edit(design_id: int):
    if request.content_length and request.content_length > _MAX_UPLOAD_BYTES:
        return jsonify(error="Nội dung thiết kế vượt giới hạn."), 413
    try:
        item = get_design(design_id, session["profile_id"])
    except Exception:
        current_app.logger.exception("Custom design ownership check failed")
        return jsonify(error="Chưa thể lưu thiết kế. Vui lòng thử lại."), 503
    if item is None:
        abort(404)
    payload = request.get_json(silent=True)
    try:
        content = _validated_content(payload, item.get("template_content"), session["profile_id"],
                                     product_spec(item["product_name"], item.get("template_content"), item.get("preview_image")))
    except DesignValidationError as error:
        return jsonify(error=str(error)), 400
    image_ok, png = _request_image(payload)
    if content is None or not image_ok:
        return jsonify(error="Dữ liệu thiết kế không hợp lệ."), 400
    try:
        saved = update_design(design_id, session["profile_id"], content)
    except Exception:
        current_app.logger.exception("Custom design update failed")
        return jsonify(error="Chưa thể lưu thiết kế. Vui lòng thử lại."), 503
    if not saved:
        abort(404)
    _store_image(design_id, png)
    return jsonify(id=design_id, redirect=f"/designs/{design_id}/edit")

# --- app/orders/service.py ---
class CheckoutError(ValueError):
    pass

# Chính sách thanh toán: chỉ thanh toán trực tuyến (chuyển khoản), cọc trước 40%, không nhận tiền mặt/COD.
ONLINE_PAYMENT_METHOD = "SePay (QR chuyển khoản)"
DEPOSIT_PERCENT = 40
DEPOSIT_RATE = Decimal(DEPOSIT_PERCENT) / Decimal(100)

def deposit_amount(total: Any) -> Decimal:
    """Tiền cọc = 40% tổng đơn (đã gồm phí giao hàng), làm tròn về đồng."""
    return (Decimal(str(total or 0)) * DEPOSIT_RATE).quantize(Decimal("1"), rounding=ROUND_HALF_UP)

def sepay_qr(order_id: int, amount: Any) -> str | None:
    bank = bank_info()
    if not bank["bank"] or not bank["account_no"]:
        return None
    return "https://qr.sepay.vn/img?" + urlencode(
        {"acc": bank["account_no"], "bank": bank["bank"], "amount": int(amount), "des": f"DH{order_id}"})

def bank_info() -> dict[str, str]:
    """Thông tin nhận chuyển khoản, cấu hình trong .env (BANK_NAME, BANK_ACCOUNT_NO, BANK_ACCOUNT_NAME)."""
    return {
        "bank": os.getenv("BANK_NAME", "").strip(),
        "account_no": os.getenv("BANK_ACCOUNT_NO", "").strip(),
        "account_name": os.getenv("BANK_ACCOUNT_NAME", "").strip(),
    }

BANK_QR_FILE = "img/bank-qr.png"  # đặt ảnh QR của cửa hàng tại static/img/bank-qr.png

def bank_qr_url() -> str | None:
    """URL ảnh QR của cửa hàng nếu file tồn tại (kèm mtime để trình duyệt tải lại khi đổi ảnh)."""
    path = Path(current_app.static_folder or "static") / BANK_QR_FILE
    if not path.is_file():
        return None
    return url_for("static", filename=BANK_QR_FILE, v=int(path.stat().st_mtime))

ZALO_SHOP_PHONE = "0347356652"  # tài khoản Zalo của cửa hàng (biểu tượng ở đầu trang)

def contact_info() -> dict[str, str]:
    """Liên hệ trực tiếp với cửa hàng: chỉ còn Zalo, hiển thị ở đầu trang web."""
    return {"zalo": f"https://zalo.me/{ZALO_SHOP_PHONE}"}

def zalo_link(phone: Any) -> str | None:
    """Liên kết mở Zalo tới số điện thoại của khách (dùng cho nhân viên)."""
    digits = re.sub(r"\D", "", str(phone or ""))
    return f"https://zalo.me/{digits}" if 9 <= len(digits) <= 11 else None

def customer_address(customer_id: int) -> str:
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            row = cursor.execute("SELECT address FROM CUSTOMER WHERE customerID = ?", (customer_id,)).fetchone()
            return (row[0] or "") if row else ""
        finally:
            cursor.close()
    finally:
        connection.close()

def customer_phone(customer_id: int) -> str:
    with _cursor() as cursor:
        row = cursor.execute("SELECT phone FROM CUSTOMER WHERE customerID = ?", (customer_id,)).fetchone()
    return (row[0] or "") if row else ""

def owns_design(customer_id: int, design_id: int) -> bool:
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            return cursor.execute(
                "SELECT 1 FROM CUSTOM_DESIGN AS cd "
                "JOIN TEMPLATE AS t ON t.designID = cd.templateID "
                "JOIN PRODUCT_TYPE AS p ON p.productID = t.productID "
                "WHERE cd.designID = ? AND cd.customerID = ? "
                "AND p.productName IN (N'Card visit', N'Name tag', N'Thiệp mời')",
                (design_id, customer_id),
            ).fetchone() is not None
        finally:
            cursor.close()
    finally:
        connection.close()

# Nhận hàng tại cửa hàng: không phí vận chuyển, khách không cần nhập địa chỉ giao hàng.
PICKUP_METHOD = "Nhận tại cửa hàng"
PICKUP_FEE = Decimal("0")

def is_pickup(method: Any) -> bool:
    return unicodedata.normalize("NFC", str(method or "")).strip().casefold() == PICKUP_METHOD.casefold()

def shop_address() -> str:
    """Địa chỉ cửa hàng để khách đến nhận (đặt SHOP_ADDRESS trong .env)."""
    return os.getenv("SHOP_ADDRESS", "").strip()

def pickup_address_text() -> str:
    """Nội dung lưu vào cột address của đơn nhận tại cửa hàng."""
    address = shop_address()
    return f"{PICKUP_METHOD}: {address}" if address else PICKUP_METHOD

def order_state_label(state: str, shipping_method: Any = None) -> str:
    if state == "Shipping" and is_pickup(shipping_method):
        return "Sẵn sàng nhận tại cửa hàng"
    return ORDER_STATE_LABELS.get(state, state)

def shipping_fee_for(method: str, stored_fee: Any) -> Decimal:
    """Giá hiện hành theo tên phương thức (đổi trong .env); phương thức khác giữ giá trong database."""
    if is_pickup(method):
        return PICKUP_FEE
    name = unicodedata.normalize("NFC", str(method)).casefold()
    if "tiết kiệm" in name or "tiet kiem" in name:
        return Decimal(os.getenv("SHIP_FEE_ECONOMY", "20000"))
    if "nhanh" in name or "express" in name:
        return Decimal(os.getenv("SHIP_FEE_FAST", "35000"))
    return Decimal(str(stored_fee))

def shipping_options() -> list[dict[str, Any]]:
    with _cursor() as cursor:
        rows = cursor.execute("SELECT method, MIN(fee) FROM SHIPMENT GROUP BY method").fetchall()
    options = [{"method": r[0], "fee": shipping_fee_for(r[0], r[1])} for r in rows if not is_pickup(r[0])]
    options.sort(key=lambda o: (o["fee"], o["method"]))
    options.append({"method": PICKUP_METHOD, "fee": PICKUP_FEE})  # luôn có, đặt cuối để mặc định vẫn là giao hàng
    return options

def cart_items(customer_id: int, quantities: dict[int, int]) -> list[dict[str, Any]]:
    if not quantities:
        return []
    design_ids = list(quantities)
    marks = ", ".join("?" for _ in design_ids)
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            rows = cursor.execute(
                "SELECT cd.designID, t.designName, p.productName, t.basePrice, cd.imageUrl, t.imageUrl "
                "FROM CUSTOM_DESIGN AS cd "
                "JOIN TEMPLATE AS t ON t.designID = cd.templateID "
                "JOIN PRODUCT_TYPE AS p ON p.productID = t.productID "
                f"WHERE cd.customerID = ? AND cd.designID IN ({marks}) "
                "AND p.productName IN (N'Card visit', N'Name tag', N'Thiệp mời')",
                [customer_id, *design_ids],
            ).fetchall()
            result = []
            for row in rows:
                quantity = quantities[int(row[0])]
                unit_price = Decimal(str(row[3]))
                image, version = design_thumbnail(int(row[0]), row[4], row[5])
                result.append({
                    "design_id": int(row[0]), "template_name": row[1],
                    "product_name": row[2], "quantity": quantity,
                    "unit_price": unit_price, "total": unit_price * quantity,
                    "image": image, "image_version": version,
                })
            return result
        finally:
            cursor.close()
    finally:
        connection.close()

def create_order(
    customer_id: int, quantities: dict[int, int], address: str,
    shipping_method: str, shipping_fee: Decimal, payment_method: str,
    phone: str,
) -> int:
    if not quantities:
        raise CheckoutError("Giỏ hàng đang trống.")
    pickup = is_pickup(shipping_method)
    if pickup:
        address = pickup_address_text()
    elif not address or len(address) > 300:
        raise CheckoutError("Địa chỉ nhận hàng không hợp lệ.")
    receiver_phone = normalize_phone(phone)
    if receiver_phone is None:
        raise CheckoutError("Số điện thoại nhận hàng không hợp lệ (ví dụ 0912345678).")
    if payment_method != ONLINE_PAYMENT_METHOD:
        raise CheckoutError("Cửa hàng chỉ nhận thanh toán trực tuyến (chuyển khoản), không nhận tiền mặt/COD.")

    design_ids = list(quantities)
    marks = ", ".join("?" for _ in design_ids)
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            rows = cursor.execute(
                "SELECT cd.designID, t.basePrice "
                "FROM CUSTOM_DESIGN AS cd "
                "JOIN TEMPLATE AS t ON t.designID = cd.templateID "
                "JOIN PRODUCT_TYPE AS p ON p.productID = t.productID "
                f"WHERE cd.customerID = ? AND cd.designID IN ({marks}) "
                "AND p.productName IN (N'Card visit', N'Name tag', N'Thiệp mời')",
                [customer_id, *design_ids],
            ).fetchall()
            if len(rows) != len(design_ids):
                raise CheckoutError("Một thiết kế không còn hợp lệ hoặc không thuộc tài khoản của bạn.")

            products = []
            subtotal = Decimal("0")
            max_total = Decimal("999999999999999999")
            for row in rows:
                design_id = int(row[0])
                quantity = quantities[design_id]
                if not isinstance(quantity, int) or quantity < 1 or quantity > 2147483647:
                    raise CheckoutError("Số lượng không hợp lệ.")
                price = Decimal(str(row[1]))
                line_total = price * quantity
                if line_total > max_total:
                    raise CheckoutError("Tổng tiền vượt giới hạn cho phép của một đơn hàng.")
                subtotal += line_total
                products.append((design_id, quantity, price))
            if subtotal > max_total:
                raise CheckoutError("Tổng tiền vượt giới hạn cho phép của một đơn hàng.")

            if pickup:
                if shipping_fee != PICKUP_FEE:
                    raise CheckoutError("Phương thức giao hàng không hợp lệ.")
                shipping_method = PICKUP_METHOD
            else:
                configured = cursor.execute(
                    "SELECT MIN(fee) FROM SHIPMENT WHERE method = ?", (shipping_method,),
                ).fetchone()
                if configured[0] is None or shipping_fee_for(shipping_method, configured[0]) != shipping_fee:
                    raise CheckoutError("Phương thức giao hàng không hợp lệ.")
            fee = shipping_fee
            total = subtotal + fee
            if total > max_total:
                raise CheckoutError("Tổng tiền vượt giới hạn cho phép của một đơn hàng.")

            order_row = cursor.execute(
                "INSERT INTO [ORDER] (address, receiverPhone, state, basePrice, customerID) "
                "OUTPUT INSERTED.orderID VALUES (?, ?, 'Pending', ?, ?)",
                (address, receiver_phone, subtotal, customer_id),
            ).fetchone()
            order_id = int(order_row[0])
            for design_id, quantity, price in products:
                cursor.execute(
                    "INSERT INTO ORDER_DETAILS (orderID, designID, quantity, basePrice) "
                    "VALUES (?, ?, ?, ?)",
                    (order_id, design_id, quantity, price),
                )
            cursor.execute(
                "INSERT INTO PAYMENT (orderID, method, state, time, total) "
                "VALUES (?, ?, 'Pending', NULL, ?)",
                (order_id, payment_method, total),
            )
            cursor.execute(
                "INSERT INTO SHIPMENT (orderID, method, fee) VALUES (?, ?, ?)",
                (order_id, shipping_method, fee),
            )
            cursor.execute(
                "INSERT INTO ORDER_STATUS_HISTORY (orderID, newState) VALUES (?, 'Pending')",
                (order_id,),
            )
            connection.commit()
            return order_id
        except Exception:
            connection.rollback()
            raise
        finally:
            cursor.close()
    finally:
        connection.close()

def list_orders(customer_id: int) -> list[dict[str, Any]]:
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            rows = cursor.execute(
                "SELECT o.orderID, o.orderDate, o.state, o.basePrice, "
                "s.method, s.fee, p.state, p.total "
                "FROM [ORDER] AS o "
                "LEFT JOIN SHIPMENT AS s ON s.orderID = o.orderID "
                "LEFT JOIN PAYMENT AS p ON p.orderID = o.orderID "
                "WHERE o.customerID = ? ORDER BY o.orderDate DESC, o.orderID DESC",
                (customer_id,),
            ).fetchall()
            return [{
                "id": row[0], "date": row[1], "state": row[2],
                "subtotal": row[3], "shipping_method": row[4], "shipping_fee": row[5],
                "payment_state": row[6], "payment_total": row[7],
            } for row in rows]
        finally:
            cursor.close()
    finally:
        connection.close()

def get_order(customer_id: int, order_id: int) -> dict[str, Any] | None:
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            header = cursor.execute(
                "SELECT o.orderID, o.orderDate, o.state, o.address, o.basePrice, "
                "s.method, s.fee, p.method, p.state, p.total, p.paidAmount, o.receiverPhone "
                "FROM [ORDER] AS o "
                "LEFT JOIN SHIPMENT AS s ON s.orderID = o.orderID "
                "LEFT JOIN PAYMENT AS p ON p.orderID = o.orderID "
                "WHERE o.orderID = ? AND o.customerID = ?",
                (order_id, customer_id),
            ).fetchone()
            if header is None:
                return None
            details = cursor.execute(
                "SELECT d.orderDetailsID, d.quantity, d.basePrice, d.total, "
                "t.designName, p.productName, r.design, r.quality, "
                "cd.designID, cd.imageUrl, t.imageUrl, r.comment "
                "FROM ORDER_DETAILS AS d "
                "JOIN CUSTOM_DESIGN AS cd ON cd.designID = d.designID "
                "JOIN TEMPLATE AS t ON t.designID = cd.templateID "
                "JOIN PRODUCT_TYPE AS p ON p.productID = t.productID "
                "LEFT JOIN REVIEW AS r ON r.orderDetailsID = d.orderDetailsID "
                "WHERE d.orderID = ? ORDER BY d.orderDetailsID",
                (order_id,),
            ).fetchall()
            history = cursor.execute(
                "SELECT newState, changedTime FROM ORDER_STATUS_HISTORY "
                "WHERE orderID = ? ORDER BY changedTime, historyID",
                (order_id,),
            ).fetchall()
            return {
                "id": header[0], "date": header[1], "state": header[2],
                "address": header[3], "subtotal": header[4], "receiver_phone": header[11] or "",
                "shipping_method": header[5], "shipping_fee": header[6],
                "payment_method": header[7], "payment_state": header[8], "total": header[9], "paid": header[10] or 0,
                "details": [{"detail_id": r[0], "quantity": r[1], "unit_price": r[2],
                             "total": r[3], "design_name": r[4], "product_name": r[5],
                             "design_score": r[6], "quality_score": r[7], "comment": r[11],
                             "image": design_thumbnail(r[8], r[9], r[10])[0],
                             "image_version": design_thumbnail(r[8], r[9], r[10])[1]}
                            for r in details],
                "history": [{"state": r[0], "time": r[1]} for r in history],
            }
        finally:
            cursor.close()
    finally:
        connection.close()

def submit_review(
    customer_id: int, order_id: int, detail_id: int, design_score: int, quality_score: int,
    comment: str = "",
) -> bool:
    if not 1 <= design_score <= 5 or not 1 <= quality_score <= 5:
        raise ValueError("Điểm đánh giá phải từ 1 đến 5.")
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            eligible = cursor.execute(
                "SELECT 1 FROM [ORDER] AS o "
                "JOIN ORDER_DETAILS AS d ON d.orderID = o.orderID "
                "LEFT JOIN REVIEW AS r ON r.orderDetailsID = d.orderDetailsID "
                "WHERE o.orderID = ? AND o.customerID = ? "
                "AND o.state = 'Delivered' AND d.orderDetailsID = ? "
                "AND r.orderDetailsID IS NULL",
                (order_id, customer_id, detail_id),
            ).fetchone()
            if eligible is None:
                return False
            cursor.execute(
                "INSERT INTO REVIEW (orderDetailsID, customerID, design, quality, comment) "
                "VALUES (?, ?, ?, ?, ?)",
                (detail_id, customer_id, design_score, quality_score, comment or None),
            )
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
        finally:
            cursor.close()
    finally:
        connection.close()

# --- app/orders/routes.py ---
orders = Blueprint("orders", __name__, url_prefix="/orders")

@orders.get("/")
@role_required("customer")
def history():
    try:
        items = list_orders(session["profile_id"])
    except Exception:
        current_app.logger.exception("Order history query failed")
        return render_page("catalog_error"), 503
    return render_page("orders_index", orders=items)

@orders.get("/<int:order_id>")
@role_required("customer")
def detail(order_id: int):
    try:
        item = get_order(session["profile_id"], order_id)
    except Exception:
        current_app.logger.exception("Order detail query failed")
        return render_page("catalog_error"), 503
    if item is None:
        abort(404)
    return render_page("orders_detail", item=item)

@orders.post("/<int:order_id>/review/<int:detail_id>")
@role_required("customer")
def review(order_id: int, detail_id: int):
    try:
        design_score = int(request.form.get("design", "0"))
        quality_score = int(request.form.get("quality", "0"))
        if not 1 <= design_score <= 5 or not 1 <= quality_score <= 5:
            raise ValueError
    except ValueError:
        flash("Điểm đánh giá phải từ 1 đến 5.", "error")
        return redirect(url_for("orders.detail", order_id=order_id))
    try:
        saved = submit_review(
            session["profile_id"], order_id, detail_id,
            design_score, quality_score,
            request.form.get("comment", "").strip()[:500],
        )
    except Exception:
        current_app.logger.exception("Order review save failed")
        flash("Chưa thể lưu đánh giá. Vui lòng thử lại.", "error")
        return redirect(url_for("orders.detail", order_id=order_id))
    if not saved:
        abort(404)
    flash("Đã lưu đánh giá.", "success")
    return redirect(url_for("orders.detail", order_id=order_id))

# --- SePay ---
def record_sepay_payment(tx_id: int, order_id: int, amount: Decimal) -> None:
    """Ghi nhận một giao dịch đúng một lần và cộng dồn số tiền đã trả."""
    with _cursor(commit=True) as cursor:
        payment = cursor.execute(
            "SELECT total, paidAmount, state FROM PAYMENT WITH (UPDLOCK, ROWLOCK) WHERE orderID = ?",
            (order_id,),
        ).fetchone()
        if payment is None or cursor.execute(
            "SELECT 1 FROM SEPAY_TRANSACTION WITH (UPDLOCK, HOLDLOCK) WHERE sepayID = ?", (tx_id,)
        ).fetchone():
            return
        cursor.execute(
            "INSERT INTO SEPAY_TRANSACTION (sepayID, orderID, amount) VALUES (?, ?, ?)",
            (tx_id, order_id, amount),
        )
        paid = Decimal(str(payment[1])) + amount
        state = str(payment[2]).strip()
        order = cursor.execute("SELECT state FROM [ORDER] WHERE orderID = ?", (order_id,)).fetchone()
        if state in ("Pending", "Failed") and str(order[0]).strip() != "Cancelled" and paid >= deposit_amount(payment[0]):
            state = "Paid"
        cursor.execute(
            "UPDATE PAYMENT SET paidAmount = ?, state = ?, time = SYSDATETIME() WHERE orderID = ?",
            (paid, state, order_id),
        )


@orders.post("/sepay-webhook")
def sepay_webhook():
    key = os.getenv("SEPAY_API_KEY", "").strip()
    sent = request.headers.get("Authorization", "")
    if not key or not hmac.compare_digest(sent.encode(), f"Apikey {key}".encode()):
        current_app.logger.warning("SePay webhook: sai hoặc thiếu API Key")
        return jsonify(success=False), 401
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(success=False), 400
    match = re.search(r"DH(\d{1,9})", f"{data.get('code') or ''} {data.get('content') or ''}", re.IGNORECASE)
    ours = str(data.get("accountNumber", "")) == bank_info()["account_no"]
    if data.get("transferType") != "in" or not match or not ours:
        current_app.logger.warning(
            "SePay webhook bị bỏ qua: loại=%s, tìm thấy mã đơn=%s, đúng tài khoản=%s",
            data.get("transferType"), bool(match), ours)
        return jsonify(success=True)  # giao dịch không thuộc đơn hàng nào
    try:
        tx_id, amount = int(data["id"]), Decimal(str(data["transferAmount"]))
        if amount <= 0:
            raise ValueError("amount")
        record_sepay_payment(tx_id, int(match.group(1)), amount)
    except Exception:
        current_app.logger.exception("SePay webhook failed")
        return jsonify(success=False), 500
    return jsonify(success=True)


@orders.get("/<int:order_id>/payment-status")
@role_required("customer")
def payment_status(order_id: int):
    item = get_order(session["profile_id"], order_id)
    if item is None:
        abort(404)
    return jsonify(paid=int(item["paid"]))


# --- app/cart/routes.py ---
cart = Blueprint("cart", __name__, url_prefix="/cart")

MAX_SQL_INT = 2_147_483_647

def _quantities() -> dict[int, int]:
    raw = session.get("cart", {})
    if not isinstance(raw, dict):
        return {}
    result = {}
    for key, value in raw.items():
        try:
            design_id, quantity = int(key), int(value)
        except (TypeError, ValueError):
            continue
        if design_id > 0 and 1 <= quantity <= MAX_SQL_INT:
            result[design_id] = quantity
    return result

def _checkout_context(customer_id: int, quantities: dict[int, int], address: str):
    items = cart_items(customer_id, quantities)
    options = shipping_options()
    subtotal = sum((item["total"] for item in items), Decimal("0"))
    return items, options, subtotal, address

@cart.get("/")
@role_required("customer")
def index():
    quantities = _quantities()
    try:
        items = cart_items(session["profile_id"], quantities)
    except Exception:
        current_app.logger.exception("Cart query failed")
        return render_page("catalog_error"), 503
    subtotal = sum((item["total"] for item in items), Decimal("0"))
    return render_page("cart_index", items=items, subtotal=subtotal)

@cart.post("/add/<int:design_id>")
@role_required("customer")
def add(design_id: int):
    try:
        owned = owns_design(session["profile_id"], design_id)
    except Exception:
        current_app.logger.exception("Cart ownership check failed")
        return render_page("catalog_error"), 503
    if not owned:
        abort(404)
    quantities = _quantities()
    try:
        quantity = int(request.form.get("quantity", "1"))
    except ValueError:
        quantity = 0
    if quantity < 1 or quantity > MAX_SQL_INT:
        flash("Số lượng không hợp lệ.", "error")
        return redirect(url_for("designs.edit", design_id=design_id))
    new_quantity = quantities.get(design_id, 0) + quantity
    if new_quantity > MAX_SQL_INT:
        flash("Số lượng vượt giới hạn.", "error")
        return redirect(url_for("designs.edit", design_id=design_id))
    quantities[design_id] = new_quantity
    session["cart"] = {str(key): value for key, value in quantities.items()}
    flash("Đã thêm thiết kế vào giỏ hàng.", "success")
    return redirect(url_for("cart.index"))

@cart.post("/update/<int:design_id>")
@role_required("customer")
def update(design_id: int):
    quantities = _quantities()
    if design_id not in quantities:
        abort(404)
    try:
        quantity = int(request.form.get("quantity", ""))
    except ValueError:
        quantity = 0
    if quantity < 1 or quantity > MAX_SQL_INT:
        flash("Số lượng không hợp lệ.", "error")
    else:
        quantities[design_id] = quantity
        session["cart"] = {str(key): value for key, value in quantities.items()}
        flash("Đã cập nhật số lượng.", "success")
    return redirect(url_for("cart.index"))

@cart.post("/remove/<int:design_id>")
@role_required("customer")
def remove(design_id: int):
    quantities = _quantities()
    quantities.pop(design_id, None)
    session["cart"] = {str(key): value for key, value in quantities.items()}
    return redirect(url_for("cart.index"))

@cart.route("/checkout", methods=["GET", "POST"])
@role_required("customer")
def checkout():
    customer_id = session["profile_id"]
    quantities = _quantities()
    address = request.form.get("address", "").strip() if request.method == "POST" else ""
    phone = request.form.get("phone", "").strip() if request.method == "POST" else ""
    try:
        items, options, subtotal, _ = _checkout_context(customer_id, quantities, address)
        if request.method == "GET":
            address = customer_address(customer_id)
            phone = customer_phone(customer_id)
    except Exception:
        current_app.logger.exception("Checkout preparation failed")
        return render_page("catalog_error"), 503
    if not items or len(items) != len(quantities):
        flash("Giỏ hàng trống hoặc có thiết kế không còn hợp lệ.", "error")
        return redirect(url_for("cart.index"))
    if not options:
        flash("Hiện chưa có phương thức giao hàng khả dụng.", "error")
        return redirect(url_for("cart.index"))

    if request.method == "POST":
        try:
            selected_index = int(request.form.get("shipping_option", "-1"))
            selected = options[selected_index] if 0 <= selected_index < len(options) else None
            if selected is None:
                raise CheckoutError("Vui lòng chọn phương thức giao hàng hợp lệ.")
            order_id = create_order(
                customer_id, quantities, address, selected["method"],
                Decimal(str(selected["fee"])),
                request.form.get("payment_method", ""),
                phone,
            )
        except CheckoutError as error:
            flash(str(error), "error")
            return render_page(
                "cart_checkout", items=items, options=options,
                address=address, phone=phone, subtotal=subtotal,
            ), 400
        except Exception:
            current_app.logger.exception("Order checkout failed")
            flash("Chưa thể tạo đơn. Vui lòng thử lại sau.", "error")
            return render_page(
                "cart_checkout", items=items, options=options,
                address=address, phone=phone, subtotal=subtotal,
            ), 503
        session.pop("cart", None)
        flash("Đặt hàng thành công. Quét mã QR SePay để thanh toán.", "success")
        return redirect(url_for("orders.detail", order_id=order_id, pay=request.form.get("pay_plan")))

    return render_page(
        "cart_checkout", items=items, options=options, address=address, phone=phone,
        subtotal=subtotal,
    )

# --- app/staff/service.py ---
ORDER_STATES = ("Pending", "Processing", "Shipping", "Delivered", "Cancelled")

ORDER_STATE_LABELS = {
    "Pending": "Đơn mới – chờ xác nhận",
    "Processing": "Đang xử lý / in ấn",
    "Shipping": "Đang giao",
    "Delivered": "Đã giao",
    "Cancelled": "Đã hủy",
}

ORDER_TRANSITIONS = {
    "Pending": ("Processing", "Cancelled"),
    "Processing": ("Shipping", "Cancelled"),
    "Shipping": ("Delivered", "Cancelled"),
    "Delivered": (),
    "Cancelled": (),
}

PAYMENT_LABELS = {
    "Pending": "Chờ thanh toán", "Paid": "Đã nhận thanh toán",
    "Failed": "Thất bại", "Refunded": "Đã hoàn tiền",
}

PAYMENT_TRANSITIONS = {
    "Pending": ("Paid", "Failed"),
    "Failed": ("Paid",),
    "Paid": ("Refunded",),
    "Refunded": (),
}

APPROVAL_LABELS = {"Pending": "Chờ duyệt", "Approved": "Đã duyệt", "Rejected": "Bị từ chối"}

STAFF_PAGE_SIZE = 20

_TEMPLATE_IMAGE_DIR = Path(__file__).resolve().parent / "static" / "img" / "templates"

_MAX_TEMPLATE_IMAGE_BYTES = 2_000_000

_MAX_MONEY = 999_999_999_999_999_999


class StaffError(ValueError):
    """A business-rule violation whose message is safe to show to staff."""


@contextmanager
def _cursor(commit: bool = False):
    """Open a cursor; commit on success when asked, roll back on any error."""
    connection = get_connection()
    try:
        cursor = connection.cursor()
        try:
            yield cursor
            if commit:
                connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            cursor.close()
    finally:
        connection.close()


def _nfc(text: str | None) -> str:
    return unicodedata.normalize("NFC", text or "").casefold()


def capabilities_for(role: str, staff_role: str) -> frozenset[str]:
    if role == "admin":
        return frozenset({"orders_view", "orders_manage", "templates", "customers"})
    return frozenset({
        "designer": {"templates"},
        "orderstaff": {"orders_view", "orders_manage"},
        "customercare": {"orders_view", "customers", "tickets"},
    }.get(staff_role, set()))


def employee_role(employee_id: int) -> str:
    with _cursor() as cursor:
        row = cursor.execute("SELECT role FROM EMPLOYEE WHERE employeeID = ?", (employee_id,)).fetchone()
    return str(row[0]).lower() if row else ""


def _like(text: str) -> str:
    escaped = text.replace("[", "[[]").replace("%", "[%]").replace("_", "[_]")
    return f"%{escaped}%"


# ---- orders ---------------------------------------------------------------
_ORDER_FROM = (
    "FROM [ORDER] AS o "
    "JOIN CUSTOMER AS c ON c.customerID = o.customerID "
    "JOIN ACCOUNT AS a ON a.accountID = c.accountID "
    "LEFT JOIN PAYMENT AS p ON p.orderID = o.orderID "
)


def _order_filters(state: str, q: str) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if state in ORDER_STATES:
        clauses.append("o.state = ?")
        params.append(state)
    if q:
        parts = ["c.fullName LIKE ?", "c.phone LIKE ?", "a.email LIKE ?"]
        values: list[Any] = [_like(q)] * 3
        if q.isdigit() and len(q) <= 9:
            parts.insert(0, "o.orderID = ?")
            values.insert(0, int(q))
        clauses.append("(" + " OR ".join(parts) + ")")
        params.extend(values)
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


def count_staff_orders(state: str, q: str) -> int:
    where, params = _order_filters(state, q)
    with _cursor() as cursor:
        return int(cursor.execute(f"SELECT COUNT(*) {_ORDER_FROM}{where}", params).fetchone()[0])


def list_staff_orders(state: str, q: str, page: int) -> list[dict[str, Any]]:
    where, params = _order_filters(state, q)
    params.extend(((page - 1) * STAFF_PAGE_SIZE, STAFF_PAGE_SIZE))
    with _cursor() as cursor:
        rows = cursor.execute(
            "SELECT o.orderID, o.orderDate, o.state, o.basePrice, c.fullName, c.phone, "
            f"p.state, p.total {_ORDER_FROM}{where} "
            "ORDER BY o.orderDate DESC, o.orderID DESC OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
            params,
        ).fetchall()
    return [{
        "id": r[0], "date": r[1], "state": r[2], "subtotal": r[3], "customer": r[4],
        "phone": r[5], "payment_state": r[6], "payment_total": r[7],
    } for r in rows]


def order_state_counts() -> dict[str, int]:
    with _cursor() as cursor:
        rows = cursor.execute("SELECT state, COUNT(*) FROM [ORDER] GROUP BY state").fetchall()
    return {str(r[0]): int(r[1]) for r in rows}


def get_staff_order(order_id: int) -> dict[str, Any] | None:
    with _cursor() as cursor:
        header = cursor.execute(
            "SELECT o.orderID, o.orderDate, o.state, o.address, o.basePrice, "
            "c.customerID, c.fullName, c.phone, a.email, s.method, s.fee, "
            "p.method, p.state, p.time, p.total, p.paidAmount, o.receiverPhone "
            "FROM [ORDER] AS o "
            "JOIN CUSTOMER AS c ON c.customerID = o.customerID "
            "JOIN ACCOUNT AS a ON a.accountID = c.accountID "
            "LEFT JOIN SHIPMENT AS s ON s.orderID = o.orderID "
            "LEFT JOIN PAYMENT AS p ON p.orderID = o.orderID "
            "WHERE o.orderID = ?",
            (order_id,),
        ).fetchone()
        if header is None:
            return None
        details = cursor.execute(
            "SELECT d.orderDetailsID, d.quantity, d.basePrice, d.total, t.designName, "
            "pt.productName, t.content, cd.designID, cd.imageUrl, t.imageUrl "
            "FROM ORDER_DETAILS AS d "
            "JOIN CUSTOM_DESIGN AS cd ON cd.designID = d.designID "
            "JOIN TEMPLATE AS t ON t.designID = cd.templateID "
            "JOIN PRODUCT_TYPE AS pt ON pt.productID = t.productID "
            "WHERE d.orderID = ? ORDER BY d.orderDetailsID",
            (order_id,),
        ).fetchall()
        history = cursor.execute(
            "SELECT h.newState, h.changedTime, e.fullName "
            "FROM ORDER_STATUS_HISTORY AS h "
            "LEFT JOIN EMPLOYEE AS e ON e.employeeID = h.employeeID "
            "WHERE h.orderID = ? ORDER BY h.changedTime, h.historyID",
            (order_id,),
        ).fetchall()

    lines = []
    for r in details:
        try:
            size = (json.loads(r[6]) if r[6] else {}).get("size", "")
        except (TypeError, ValueError, AttributeError):
            size = ""
        own_image, _ = design_image_info(int(r[7]), r[8])
        image, version = design_thumbnail(int(r[7]), r[8], r[9])
        lines.append({
            "detail_id": r[0], "quantity": r[1], "unit_price": r[2], "total": r[3],
            "design_name": r[4], "product_name": r[5], "size": size, "design_id": r[7],
            "image": image, "image_version": version, "has_custom_image": own_image is not None,
        })
    return {
        "id": header[0], "date": header[1], "state": header[2], "address": header[3],
        "subtotal": header[4], "receiver_phone": header[16] or "", "customer_id": header[5], "customer": header[6],
        "phone": header[7], "email": header[8], "shipping_method": header[9],
        "shipping_fee": header[10] or 0, "payment_method": header[11],
        "payment_state": header[12], "payment_time": header[13], "total": header[14], "paid": header[15] or 0,
        "details": lines,
        "history": [{"state": r[0], "time": r[1], "employee": r[2]} for r in history],
    }


def update_order_state(order_id: int, new_state: str, employee_id: int | None) -> None:
    with _cursor(commit=True) as cursor:
        row = cursor.execute(
            "SELECT state FROM [ORDER] WITH (UPDLOCK, ROWLOCK) WHERE orderID = ?", (order_id,)
        ).fetchone()
        if row is None:
            raise LookupError("Order not found")
        current = str(row[0]).strip()
        if new_state not in ORDER_TRANSITIONS.get(current, ()):
            raise StaffError(
                f"Không thể chuyển đơn từ “{ORDER_STATE_LABELS.get(current, current)}” "
                f"sang “{ORDER_STATE_LABELS.get(new_state, new_state)}”."
            )
        if new_state == "Processing":
            pay = cursor.execute("SELECT state FROM PAYMENT WHERE orderID = ?", (order_id,)).fetchone()
            if pay is None or str(pay[0]).strip() != "Paid":
                raise StaffError("Chưa nhận được tiền cọc 40% nên chưa thể chuyển đơn sang xử lý.")
        cursor.execute("UPDATE [ORDER] SET state = ? WHERE orderID = ?", (new_state, order_id))
        cursor.execute(
            "INSERT INTO ORDER_STATUS_HISTORY (orderID, newState, employeeID, employeeRole) VALUES (?, ?, ?, ?)",
            (order_id, new_state, employee_id, "OrderStaff" if employee_id else None),
        )


def update_payment_state(order_id: int, new_state: str) -> None:
    with _cursor(commit=True) as cursor:
        row = cursor.execute(
            "SELECT p.state, o.state FROM PAYMENT AS p WITH (UPDLOCK, ROWLOCK) "
            "JOIN [ORDER] AS o ON o.orderID = p.orderID WHERE p.orderID = ?",
            (order_id,),
        ).fetchone()
        if row is None:
            raise LookupError("Payment not found")
        current, order_state = str(row[0]).strip(), str(row[1]).strip()
        if new_state not in PAYMENT_TRANSITIONS.get(current, ()):
            raise StaffError(
                f"Không thể chuyển thanh toán từ “{PAYMENT_LABELS.get(current, current)}” "
                f"sang “{PAYMENT_LABELS.get(new_state, new_state)}”."
            )
        if new_state == "Paid" and order_state == "Cancelled":
            raise StaffError("Đơn đã hủy nên không thể ghi nhận đã thanh toán.")
        if new_state == "Paid":
            cursor.execute(
                "UPDATE PAYMENT SET state = 'Paid', time = SYSDATETIME(), "
                "paidAmount = CASE WHEN paidAmount < ROUND(total * ? / 100.0, 0) "
                "THEN ROUND(total * ? / 100.0, 0) ELSE paidAmount END WHERE orderID = ?",
                (DEPOSIT_PERCENT, DEPOSIT_PERCENT, order_id),
            )
        else:
            cursor.execute("UPDATE PAYMENT SET state = ? WHERE orderID = ?", (new_state, order_id))


# ---- customers (read-only lookup) ----------------------------------------
def _customer_filters(q: str) -> tuple[str, list[Any]]:
    if not q:
        return "", []
    parts = ["c.fullName LIKE ?", "c.phone LIKE ?", "a.email LIKE ?"]
    values: list[Any] = [_like(q)] * 3
    if q.isdigit() and len(q) <= 9:
        parts.insert(0, "c.customerID = ?")
        values.insert(0, int(q))
    return " WHERE (" + " OR ".join(parts) + ")", values


_CUSTOMER_FROM = "FROM CUSTOMER AS c JOIN ACCOUNT AS a ON a.accountID = c.accountID "


def count_customers(q: str) -> int:
    where, params = _customer_filters(q)
    with _cursor() as cursor:
        return int(cursor.execute(f"SELECT COUNT(*) {_CUSTOMER_FROM}{where}", params).fetchone()[0])


def list_customers(q: str, page: int) -> list[dict[str, Any]]:
    where, params = _customer_filters(q)
    params.extend(((page - 1) * STAFF_PAGE_SIZE, STAFF_PAGE_SIZE))
    with _cursor() as cursor:
        rows = cursor.execute(
            "SELECT c.customerID, c.fullName, a.email, c.phone, c.address, a.isActive, a.createdAt, "
            "(SELECT COUNT(*) FROM [ORDER] AS o WHERE o.customerID = c.customerID) "
            f"{_CUSTOMER_FROM}{where} ORDER BY c.customerID DESC "
            "OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
            params,
        ).fetchall()
    return [{
        "id": r[0], "name": r[1], "email": r[2], "phone": r[3] or "", "address": r[4] or "",
        "active": bool(r[5]), "created": r[6], "orders": int(r[7]),
    } for r in rows]


# ---- templates ------------------------------------------------------------
def product_type_options() -> list[dict[str, Any]]:
    with _cursor() as cursor:
        rows = cursor.execute(
            "SELECT MIN(productID), MIN(productName) FROM PRODUCT_TYPE "
            "WHERE LOWER(LTRIM(RTRIM(productName))) IN (?, ?, ?) "
            "GROUP BY LOWER(LTRIM(RTRIM(productName))) ORDER BY MIN(productID)",
            _NORMALIZED_PRODUCT_NAMES,
        ).fetchall()
    return [{"id": int(r[0]), "name": str(r[1]).strip()} for r in rows]


def _template_filters(status: str, product_id: int | None, q: str) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status in APPROVAL_LABELS:
        clauses.append("t.approvalStatus = ?")
        params.append(status)
    if product_id:
        clauses.append("t.productID = ?")
        params.append(product_id)
    if q:
        clauses.append("(t.designName LIKE ? OR t.info LIKE ?)")
        params.extend((_like(q), _like(q)))
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


_TEMPLATE_FROM = "FROM TEMPLATE AS t JOIN PRODUCT_TYPE AS p ON p.productID = t.productID "


def count_staff_templates(status: str, product_id: int | None, q: str) -> int:
    where, params = _template_filters(status, product_id, q)
    with _cursor() as cursor:
        return int(cursor.execute(f"SELECT COUNT(*) {_TEMPLATE_FROM}{where}", params).fetchone()[0])


def list_staff_templates(status: str, product_id: int | None, q: str, page: int) -> list[dict[str, Any]]:
    where, params = _template_filters(status, product_id, q)
    params.extend(((page - 1) * STAFF_PAGE_SIZE, STAFF_PAGE_SIZE))
    with _cursor() as cursor:
        rows = cursor.execute(
            "SELECT t.designID, t.designName, t.imageUrl, t.basePrice, t.info, "
            "t.approvalStatus, p.productName, t.isActive, t.rejectNote, e.fullName "
            f"{_TEMPLATE_FROM}LEFT JOIN EMPLOYEE AS e ON e.employeeID = t.designerID{where} "
            "ORDER BY t.designID DESC OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
            params,
        ).fetchall()
    result = []
    for r in rows:
        preview = _preview_image_path(r[2])
        result.append({
            "id": r[0], "name": r[1], "preview_image": preview,
            "preview_version": _preview_image_version(preview), "price": r[3],
            "info": r[4] or "", "approval": r[5], "product_name": r[6],
            "active": bool(r[7]), "note": r[8] or "", "designer": r[9] or "",
        })
    return result


def count_pending_templates() -> int:
    with _cursor() as cursor:
        return int(cursor.execute(
            "SELECT COUNT(*) FROM TEMPLATE WHERE approvalStatus = 'Pending'"
        ).fetchone()[0])


def get_staff_template(template_id: int) -> dict[str, Any] | None:
    with _cursor() as cursor:
        r = cursor.execute(
            "SELECT t.designID, t.designName, t.imageUrl, t.content, t.basePrice, t.info, "
            "t.productID, t.approvalStatus, t.isActive "
            "FROM TEMPLATE AS t WHERE t.designID = ?",
            (template_id,),
        ).fetchone()
    if r is None:
        return None
    try:
        content = json.loads(r[3]) if r[3] else {}
    except (TypeError, ValueError):
        content = {}
    if not isinstance(content, dict):
        content = {}
    preview = _preview_image_path(r[2])
    return {
        "id": r[0], "name": r[1], "image_url": r[2], "content": content, "price": r[4],
        "info": r[5] or "", "product_id": r[6], "approval": r[7], "active": bool(r[8]),
        "preview_image": preview, "preview_version": _preview_image_version(preview),
    }


def save_template(
    template_id: int | None, *, name: str, product_id: int, price: int, info: str,
    image_url: str | None, content: dict[str, Any], approval: str, active: bool,
) -> int:
    payload = json.dumps(content, ensure_ascii=False, separators=(",", ":"))
    with _cursor(commit=True) as cursor:
        if template_id is None:
            row = cursor.execute(
                "INSERT INTO TEMPLATE (designName, imageUrl, content, basePrice, info, productID, isActive, designerID, designerRole, approvalStatus) "
                "OUTPUT INSERTED.designID VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (name, image_url, payload, price, info or None, product_id, int(active),
                 *((session["profile_id"], "Designer") if session.get("staff_role") == "designer" else (None, None)),
                 approval),
            ).fetchone()
            return int(row[0])
        cursor.execute(
            "UPDATE TEMPLATE SET designName = ?, imageUrl = ?, content = ?, basePrice = ?, "
            "info = ?, productID = ?, isActive = ?, approvalStatus = ?, rejectNote = NULL WHERE designID = ?",
            (name, image_url, payload, price, info or None, product_id, int(active), approval, template_id),
        )
        if cursor.rowcount != 1:
            raise LookupError("Template not found")
        return template_id


def set_template_active(template_id: int, active: bool) -> None:
    with _cursor(commit=True) as cursor:
        cursor.execute("UPDATE TEMPLATE SET isActive = ? WHERE designID = ?", (int(active), template_id))
        if cursor.rowcount != 1:
            raise LookupError("Template not found")


def delete_template(template_id: int) -> None:
    set_template_active(template_id, False)


def review_template(template_id: int, decision: str, note: str = "") -> None:
    """Admin duyệt (hiện cho khách) hoặc từ chối (ẩn, kèm lý do)."""
    if decision not in ("approve", "reject"):
        raise StaffError("Thao tác không hợp lệ.")
    if decision == "reject" and not note:
        raise StaffError("Vui lòng nhập lý do từ chối để nhân viên thiết kế chỉnh sửa.")
    approved = decision == "approve"
    with _cursor(commit=True) as cursor:
        cursor.execute(
            "UPDATE TEMPLATE SET approvalStatus = ?, isActive = ?, rejectNote = ? WHERE designID = ?",
            ("Approved" if approved else "Rejected", int(approved), None if approved else note, template_id),
        )
        if cursor.rowcount != 1:
            raise LookupError("Template not found")


def update_template_price(template_id: int, price: int) -> None:
    with _cursor(commit=True) as cursor:
        cursor.execute("UPDATE TEMPLATE SET basePrice = ? WHERE designID = ?", (price, template_id))
        if cursor.rowcount != 1:
            raise LookupError("Template not found")


def _image_extension(raw: bytes) -> str | None:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if raw.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return ".webp"
    return None


def store_template_image(raw: bytes) -> str:
    """Save a validated template image and return its /img/templates/... URL."""
    extension = _image_extension(raw)
    if extension is None:
        raise StaffError("Ảnh mẫu chỉ hỗ trợ PNG, JPG hoặc WEBP hợp lệ.")
    if len(raw) > _MAX_TEMPLATE_IMAGE_BYTES:
        raise StaffError("Ảnh mẫu vượt quá 2 MB.")
    _TEMPLATE_IMAGE_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"tpl_{secrets.token_hex(8)}{extension}"
    (_TEMPLATE_IMAGE_DIR / filename).write_bytes(raw)
    return f"/img/templates/{filename}"


def remove_template_image(image_url: str | None) -> None:
    """Delete a just-uploaded image when the database write failed."""
    if image_url and re.fullmatch(r"/img/templates/tpl_[0-9a-f]{16}\.(png|jpg|webp)", image_url):
        try:
            (_TEMPLATE_IMAGE_DIR / PurePosixPath(image_url).name).unlink()
        except OSError:
            pass


# ---- accounts (admin) -----------------------------------------------------
_ACCOUNT_FROM = (
    "FROM ACCOUNT AS a "
    "LEFT JOIN CUSTOMER AS c ON c.accountID = a.accountID "
    "LEFT JOIN EMPLOYEE AS e ON e.accountID = a.accountID "
    "LEFT JOIN ADMIN AS ad ON ad.accountID = a.accountID "
)


def _account_filters(role: str, status: str, q: str) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if role in {"Customer", "Admin", *STAFF_ROLES.values()}:
        clauses.append("a.role = ?")
        params.append(role)
    if status == "active":
        clauses.append("a.isActive = 1")
    elif status == "locked":
        clauses.append("a.isActive = 0")
    if q:
        clauses.append(
            "(a.username LIKE ? OR a.email LIKE ? OR COALESCE(c.fullName, e.fullName, ad.fullName) LIKE ?)"
        )
        params.extend((_like(q),) * 3)
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


def count_accounts(role: str, status: str, q: str) -> int:
    where, params = _account_filters(role, status, q)
    with _cursor() as cursor:
        return int(cursor.execute(f"SELECT COUNT(*) {_ACCOUNT_FROM}{where}", params).fetchone()[0])


def _account_row(r: Any) -> dict[str, Any]:
    return {
        "id": r[0], "username": r[1], "email": r[2], "role": r[3], "active": bool(r[4]),
        "created": r[5], "full_name": r[6] or "", "phone": r[7] or "", "position": r[8] or "",
        "address": r[9] if len(r) > 9 and r[9] else "",
    }


def list_accounts(role: str, status: str, q: str, page: int) -> list[dict[str, Any]]:
    where, params = _account_filters(role, status, q)
    params.extend(((page - 1) * STAFF_PAGE_SIZE, STAFF_PAGE_SIZE))
    with _cursor() as cursor:
        rows = cursor.execute(
            "SELECT a.accountID, a.username, a.email, a.role, a.isActive, a.createdAt, "
            "COALESCE(c.fullName, e.fullName, ad.fullName), COALESCE(c.phone, e.phone, ad.phone), e.position "
            f"{_ACCOUNT_FROM}{where} ORDER BY a.accountID DESC OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
            params,
        ).fetchall()
    return [_account_row(r) for r in rows]


def get_account(account_id: int) -> dict[str, Any] | None:
    with _cursor() as cursor:
        r = cursor.execute(
            "SELECT a.accountID, a.username, a.email, a.role, a.isActive, a.createdAt, "
            "COALESCE(c.fullName, e.fullName, ad.fullName), COALESCE(c.phone, e.phone, ad.phone), "
            "e.position, COALESCE(c.address, e.address) "
            f"{_ACCOUNT_FROM}WHERE a.accountID = ?",
            (account_id,),
        ).fetchone()
    return _account_row(r) if r else None


def update_account(
    account_id: int, *, full_name: str, phone: str | None, address: str | None,
    position: str | None, new_password: str,
) -> None:
    with _cursor(commit=True) as cursor:
        row = cursor.execute(
            "SELECT role FROM ACCOUNT WITH (UPDLOCK, ROWLOCK) WHERE accountID = ?", (account_id,)
        ).fetchone()
        if row is None:
            raise LookupError("Account not found")
        role = str(row[0]).strip()
        if role == "Customer":
            cursor.execute(
                "UPDATE CUSTOMER SET fullName = ?, phone = ?, address = ? WHERE accountID = ?",
                (full_name, phone, address, account_id),
            )
        elif role in STAFF_ROLES.values():
            cursor.execute(
                "UPDATE EMPLOYEE SET fullName = ?, phone = ?, address = ?, position = ? WHERE accountID = ?",
                (full_name, phone, address, position, account_id),
            )
        else:
            cursor.execute(
                "UPDATE ADMIN SET fullName = ?, phone = ? WHERE accountID = ?",
                (full_name, phone, account_id),
            )
        if new_password:
            cursor.execute(
                "UPDATE ACCOUNT SET [password] = ? WHERE accountID = ?",
                (generate_password_hash(new_password, method="scrypt"), account_id),
            )


def set_account_active(account_id: int, active: bool, actor_account_id: int) -> None:
    if account_id == actor_account_id and not active:
        raise StaffError("Bạn không thể tự khóa tài khoản đang đăng nhập.")
    with _cursor(commit=True) as cursor:
        cursor.execute("UPDATE ACCOUNT SET isActive = ? WHERE accountID = ?", (1 if active else 0, account_id))
        if cursor.rowcount != 1:
            raise LookupError("Account not found")


def delete_account(account_id: int, actor_account_id: int) -> None:
    if account_id == actor_account_id:
        raise StaffError("Bạn không thể tự xóa tài khoản đang đăng nhập.")
    blocked = StaffError("Tài khoản đã phát sinh dữ liệu (thiết kế, đơn hàng hoặc lịch sử xử lý) nên không thể xóa. Hãy khóa tài khoản.")
    with _cursor(commit=True) as cursor:
        row = cursor.execute(
            "SELECT role FROM ACCOUNT WITH (UPDLOCK, ROWLOCK) WHERE accountID = ?", (account_id,)
        ).fetchone()
        if row is None:
            raise LookupError("Account not found")
        role = str(row[0]).strip()
        if role == "Customer":
            used = cursor.execute(
                "SELECT (SELECT COUNT(*) FROM CUSTOM_DESIGN AS cd JOIN CUSTOMER AS c ON c.customerID = cd.customerID WHERE c.accountID = ?) "
                "+ (SELECT COUNT(*) FROM [ORDER] AS o JOIN CUSTOMER AS c ON c.customerID = o.customerID WHERE c.accountID = ?) "
                "+ (SELECT COUNT(*) FROM REVIEW AS r JOIN CUSTOMER AS c ON c.customerID = r.customerID WHERE c.accountID = ?)",
                (account_id, account_id, account_id),
            ).fetchone()[0]
            if used:
                raise blocked
            cursor.execute("DELETE FROM CUSTOMER WHERE accountID = ?", (account_id,))
        elif role in STAFF_ROLES.values():
            used = cursor.execute(
                "SELECT COUNT(*) FROM ORDER_STATUS_HISTORY AS h "
                "JOIN EMPLOYEE AS e ON e.employeeID = h.employeeID WHERE e.accountID = ?",
                (account_id,),
            ).fetchone()[0]
            if used:
                raise blocked
            cursor.execute("DELETE FROM EMPLOYEE WHERE accountID = ?", (account_id,))
        else:
            cursor.execute("DELETE FROM ADMIN WHERE accountID = ?", (account_id,))
        cursor.execute("DELETE FROM ACCOUNT WHERE accountID = ?", (account_id,))


# ---- reports (admin) ------------------------------------------------------
def _months(start: date, end: date) -> list[tuple[int, int]]:
    result, year, month = [], start.year, start.month
    while (year, month) <= (end.year, end.month):
        result.append((year, month))
        month += 1
        if month > 12:
            year, month = year + 1, 1
    return result


def build_report(start: date, end: date) -> dict[str, Any]:
    lower = datetime.combine(start, datetime.min.time())
    upper = datetime.combine(end + timedelta(days=1), datetime.min.time())
    window = (lower, upper)
    order_value = "CASE WHEN o.state <> 'Cancelled' THEN COALESCE(p.total, o.basePrice) ELSE 0 END"
    paid_value = "CASE WHEN p.state = 'Paid' THEN p.paidAmount ELSE 0 END"
    order_from = "FROM [ORDER] AS o LEFT JOIN PAYMENT AS p ON p.orderID = o.orderID "
    in_range = "o.orderDate >= ? AND o.orderDate < ?"
    with _cursor() as cursor:
        totals = cursor.execute(
            f"SELECT COUNT(*), COALESCE(SUM({order_value}), 0), COALESCE(SUM({paid_value}), 0) "
            f"{order_from}WHERE {in_range}", window,
        ).fetchone()
        by_state = cursor.execute(
            f"SELECT o.state, COUNT(*) {order_from}WHERE {in_range} GROUP BY o.state", window,
        ).fetchall()
        monthly = cursor.execute(
            f"SELECT YEAR(o.orderDate), MONTH(o.orderDate), COUNT(*), SUM({order_value}), SUM({paid_value}) "
            f"{order_from}WHERE {in_range} GROUP BY YEAR(o.orderDate), MONTH(o.orderDate)", window,
        ).fetchall()
        customers = cursor.execute(
            "SELECT YEAR(createdAt), MONTH(createdAt), COUNT(*) FROM ACCOUNT "
            "WHERE role = 'Customer' AND createdAt >= ? AND createdAt < ? "
            "GROUP BY YEAR(createdAt), MONTH(createdAt)", window,
        ).fetchall()
        top = cursor.execute(
            "SELECT TOP (10) t.designName, pt.productName, SUM(d.quantity), COUNT(DISTINCT o.orderID), "
            "SUM(d.total), AVG(CAST(r.design AS FLOAT)), AVG(CAST(r.quality AS FLOAT)) "
            "FROM ORDER_DETAILS AS d "
            "JOIN [ORDER] AS o ON o.orderID = d.orderID "
            "JOIN CUSTOM_DESIGN AS cd ON cd.designID = d.designID "
            "JOIN TEMPLATE AS t ON t.designID = cd.templateID "
            "JOIN PRODUCT_TYPE AS pt ON pt.productID = t.productID "
            "LEFT JOIN REVIEW AS r ON r.orderDetailsID = d.orderDetailsID "
            f"WHERE o.state <> 'Cancelled' AND {in_range} "
            "GROUP BY t.designID, t.designName, pt.productName "
            "ORDER BY SUM(d.quantity) DESC, SUM(d.total) DESC", window,
        ).fetchall()
        staff_rows = cursor.execute(
            "SELECT e.fullName, e.position, COUNT(*), COUNT(DISTINCT h.orderID), "
            "SUM(CASE WHEN h.newState = 'Delivered' THEN 1 ELSE 0 END) "
            "FROM ORDER_STATUS_HISTORY AS h JOIN EMPLOYEE AS e ON e.employeeID = h.employeeID "
            "WHERE h.changedTime >= ? AND h.changedTime < ? "
            "GROUP BY e.employeeID, e.fullName, e.position ORDER BY COUNT(*) DESC", window,
        ).fetchall()
        ratings = cursor.execute(
            "SELECT COUNT(*), AVG(CAST(r.design AS FLOAT)), AVG(CAST(r.quality AS FLOAT)) "
            "FROM REVIEW AS r JOIN ORDER_DETAILS AS d ON d.orderDetailsID = r.orderDetailsID "
            "JOIN [ORDER] AS o ON o.orderID = d.orderID "
            f"WHERE {in_range}", window,
        ).fetchone()

    month_map = {(int(r[0]), int(r[1])): r for r in monthly}
    customer_map = {(int(r[0]), int(r[1])): int(r[2]) for r in customers}
    rows = []
    for year, month in _months(start, end):
        m = month_map.get((year, month))
        rows.append({
            "label": f"{month:02d}/{year}", "orders": int(m[2]) if m else 0,
            "value": Decimal(m[3] or 0) if m else Decimal(0),
            "paid": Decimal(m[4] or 0) if m else Decimal(0),
            "new_customers": customer_map.get((year, month), 0),
        })
    peak = max((row["value"] for row in rows), default=Decimal(0))
    for row in rows:
        row["bar"] = int(row["value"] * 100 / peak) if peak else 0
    return {
        "orders": int(totals[0]), "value": Decimal(totals[1] or 0), "paid": Decimal(totals[2] or 0),
        "new_customers": sum(customer_map.values()),
        "by_state": {str(r[0]): int(r[1]) for r in by_state},
        "months": rows,
        "top": [{
            "name": r[0], "product": r[1], "quantity": int(r[2]), "orders": int(r[3]),
            "total": Decimal(r[4] or 0), "design": r[5], "quality": r[6],
        } for r in top],
        "staff": [{
            "name": r[0], "position": r[1] or "", "changes": int(r[2]),
            "orders": int(r[3]), "delivered": int(r[4] or 0),
        } for r in staff_rows],
        "reviews": int(ratings[0]), "avg_design": ratings[1], "avg_quality": ratings[2],
    }


# --- app/staff/routes.py ---
staff = Blueprint("staff", __name__, url_prefix="/staff")
support = Blueprint("support", __name__, url_prefix="/support")

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")

_TEMPLATE_SIZE = re.compile(r"^(?:\d{1,4}(?:\.\d)?x\d{1,4}(?:\.\d)?mm|A5)$")

_LAYOUT = re.compile(r"^[A-Za-z0-9_-]{1,50}$")

_STANDARD_POSITIONS = (
    "Nhân viên thiết kế", "Nhân viên xử lý đơn hàng", "Nhân viên chăm sóc khách hàng",
)


def _staff_caps() -> frozenset[str]:
    if "staff_caps" not in g:
        role = session.get("role", "")
        position = employee_role(session["profile_id"]) if role == "employee" else ""
        g.staff_caps = capabilities_for(role, position)
    return g.staff_caps


def staff_required(capability: str) -> Callable[[F], F]:
    """Employee/admin only, and the employee's position must grant `capability`."""
    def decorate(view: F) -> F:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            try:
                allowed = capability in _staff_caps()
            except Exception:
                current_app.logger.exception("Staff capability lookup failed")
                abort(503)
            if not allowed:
                abort(403)
            return view(*args, **kwargs)

        return role_required("employee", "admin")(wrapped)  # type: ignore[return-value]

    return decorate


def _employee_id() -> int | None:
    return int(session["profile_id"]) if session.get("role") == "employee" else None


def _arg(name: str) -> str:
    return request.args.get(name, "").strip()[:100]


def _int_arg(name: str) -> int | None:
    try:
        value = int(request.args.get(name, ""))
    except ValueError:
        return None
    return value if 0 < value <= 2_147_483_647 else None


def _paginate(total: int) -> tuple[int, int]:
    pages = max(1, ceil(total / STAFF_PAGE_SIZE))
    try:
        page = int(request.args.get("page", "1"))
    except ValueError:
        page = 1
    return min(max(1, page), pages), pages


def _clean_args(**values: Any) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value not in ("", None)}


def _back(default: str):
    """Redirect to the page the form came from, only when it is on this site."""
    referrer = request.referrer or ""
    parsed = urlparse(referrer)
    if parsed.netloc == request.host and parsed.path.startswith("/"):
        return redirect(parsed.path + (f"?{parsed.query}" if parsed.query else ""))
    return redirect(default)


def _db_error(message: str):
    current_app.logger.exception(message)
    return render_page("catalog_error"), 503


def _dashboard_context(role: str) -> dict[str, Any]:
    """Dashboard data. Cards only cover pages that the top navigation does not link to."""
    menu: list[dict[str, str]] = []
    counts: dict[str, int] = {}
    failed = False
    try:
        if "orders_view" in _staff_caps():
            counts = order_state_counts()
    except Exception:
        current_app.logger.exception("Dashboard data failed")
        failed = True
    if role == "employee" and session.get("staff_role") == "designer":
        menu = [
            {"title": "Quản lý mẫu thiết kế", "desc": "Tạo mới, chỉnh sửa và theo dõi trạng thái các mẫu thiết kế.", "url": url_for("staff.templates")},
        ]
    if role == "admin":
        try:
            pending = count_pending_templates()
        except Exception:
            current_app.logger.exception("Pending template count failed")
            pending, failed = 0, True
        menu = [
            {"title": f"Duyệt thiết kế ({pending})", "desc": "Mẫu mới hoặc vừa sửa đang chờ bạn duyệt.", "url": url_for("staff.templates", status="Pending")},
            {"title": "Bảng giá", "desc": "Điều chỉnh giá theo mẫu.", "url": url_for("admin.prices")},
            {"title": "Đơn hàng", "desc": "Tiếp nhận, kiểm tra và theo dõi đơn.", "url": url_for("staff.order_list")},
            {"title": "Quản lý mẫu", "desc": "Tạo, sửa, xóa mẫu thiết kế.", "url": url_for("staff.templates")},
            {"title": "Tra cứu khách hàng", "desc": "Tìm hồ sơ để hỗ trợ (chỉ xem).", "url": url_for("staff.customers")},
        ]
    return {"menu": menu, "order_counts": counts, "dashboard_failed": failed}


# ---- customer support tickets --------------------------------------------
TICKET_STATUS = {"Open": "Mới", "InProgress": "Đang xử lý", "Forwarded": "Đã chuyển tiếp", "Resolved": "Đã giải quyết", "Closed": "Đã đóng"}
TICKET_FORWARD = {"": "Không chuyển", "Designer": "NV thiết kế", "OrderStaff": "NV xử lý đơn", "Admin": "Quản trị viên"}
TICKET_TYPES = {
    "Support": "Tư vấn / hỗ trợ",
    "Complaint": "Khiếu nại",
}


def _ticket_messages(ticket_id: int) -> list[dict[str, Any]]:
    with _cursor() as cursor:
        rows = cursor.execute(
            "SELECT messageID, senderType, senderID, message, createdAt "
            "FROM SUPPORT_TICKET_MESSAGE WHERE ticketID = ? ORDER BY createdAt, messageID",
            (ticket_id,),
        ).fetchall()
    return [{"id": r[0], "sender_type": r[1], "sender_id": r[2], "message": r[3], "created_at": r[4]} for r in rows]


@support.get("/")
@role_required("customer")
def customer_tickets():
    customer_id = session["profile_id"]
    try:
        with _cursor() as cursor:
            rows = cursor.execute(
                "SELECT ticketID, orderID, ticketType, content, priority, status, createdAt, resolution "
                "FROM SUPPORT_TICKET WHERE customerID = ? ORDER BY createdAt DESC, ticketID DESC",
                (customer_id,),
            ).fetchall()
        items = [{"id": r[0], "order_id": r[1], "type": TICKET_TYPES.get(r[2], r[2]),
                  "content": r[3], "priority": r[4], "status": r[5], "created_at": r[6],
                  "resolution": r[7]} for r in rows]
    except Exception:
        return _db_error("Customer ticket list failed")
    return render_page("customer_tickets", items=items, statuses=TICKET_STATUS)


@support.route("/new", methods=["GET", "POST"])
@role_required("customer")
def customer_ticket_new():
    customer_id = session["profile_id"]
    values = {"ticket_type": request.form.get("ticket_type", "Support"),
              "order_id": request.form.get("order_id", ""),
              "priority": request.form.get("priority", "Normal"),
              "content": request.form.get("content", "").strip()}
    try:
        with _cursor() as cursor:
            order_rows = cursor.execute(
                "SELECT orderID FROM [ORDER] WHERE customerID = ? ORDER BY orderDate DESC, orderID DESC",
                (customer_id,),
            ).fetchall()
        order_options = [int(r[0]) for r in order_rows]
    except Exception:
        return _db_error("Customer support form load failed")

    if request.method == "POST":
        errors = []
        if values["ticket_type"] not in TICKET_TYPES:
            errors.append("Vui lòng chọn loại yêu cầu hợp lệ.")
        if values["priority"] not in {"Normal", "High"}:
            errors.append("Mức độ ưu tiên không hợp lệ.")
        if not values["content"] or len(values["content"]) > 2000:
            errors.append("Nội dung cần từ 1 đến 2.000 ký tự.")
        order_id = None
        if values["order_id"]:
            if not values["order_id"].isdigit() or int(values["order_id"]) not in order_options:
                errors.append("Đơn hàng liên quan không hợp lệ.")
            else:
                order_id = int(values["order_id"])
        if errors:
            for error in errors:
                flash(error, "error")
            return render_page("customer_ticket_new", values=values, order_options=order_options,
                               ticket_types=TICKET_TYPES), 400
        try:
            with _cursor(commit=True) as cursor:
                row = cursor.execute(
                    "INSERT INTO SUPPORT_TICKET (customerID, orderID, ticketType, content, priority, status, createdAt) "
                    "OUTPUT INSERTED.ticketID VALUES (?, ?, ?, ?, ?, 'Open', SYSDATETIME())",
                    (customer_id, order_id, values["ticket_type"], values["content"], values["priority"]),
                ).fetchone()
                ticket_id = int(row[0])
        except Exception:
            current_app.logger.exception("Customer ticket creation failed")
            flash("Chưa thể gửi phiếu hỗ trợ. Vui lòng thử lại.", "error")
            return render_page("customer_ticket_new", values=values, order_options=order_options,
                               ticket_types=TICKET_TYPES), 503
        flash(f"Đã gửi phiếu hỗ trợ #{ticket_id}.", "success")
        return redirect(url_for("support.customer_ticket_detail", ticket_id=ticket_id))
    return render_page("customer_ticket_new", values=values, order_options=order_options,
                       ticket_types=TICKET_TYPES)


@support.route("/<int:ticket_id>", methods=["GET", "POST"])
@role_required("customer")
def customer_ticket_detail(ticket_id: int):
    customer_id = session["profile_id"]
    try:
        with _cursor() as cursor:
            row = cursor.execute(
                "SELECT ticketID, orderID, ticketType, content, priority, status, createdAt, resolution "
                "FROM SUPPORT_TICKET WHERE ticketID = ? AND customerID = ?",
                (ticket_id, customer_id),
            ).fetchone()
        if row is None:
            abort(404)
        if request.method == "POST":
            message = request.form.get("message", "").strip()
            if not message or len(message) > 2000:
                flash("Tin nhắn cần từ 1 đến 2.000 ký tự.", "error")
            elif row[5] == "Closed":
                flash("Phiếu đã đóng. Vui lòng tạo phiếu mới nếu cần hỗ trợ thêm.", "error")
            else:
                with _cursor(commit=True) as cursor:
                    cursor.execute(
                        "INSERT INTO SUPPORT_TICKET_MESSAGE (ticketID, senderType, senderID, message, createdAt) "
                        "VALUES (?, 'Customer', ?, ?, SYSDATETIME())",
                        (ticket_id, customer_id, message),
                    )
                    if row[5] == "Resolved":
                        cursor.execute("UPDATE SUPPORT_TICKET SET status = 'InProgress' WHERE ticketID = ?", (ticket_id,))
                flash("Đã gửi phản hồi cho nhân viên CSKH.", "success")
                return redirect(url_for("support.customer_ticket_detail", ticket_id=ticket_id))
        item = {"id": row[0], "order_id": row[1], "type": TICKET_TYPES.get(row[2], row[2]),
                "content": row[3], "priority": row[4], "status": row[5], "created_at": row[6],
                "resolution": row[7]}
        messages = _ticket_messages(ticket_id)
    except HTTPException:
        raise
    except Exception:
        current_app.logger.exception("Customer ticket detail failed")
        return _db_error("Customer ticket detail failed")
    return render_page("customer_ticket_detail", item=item, messages=messages, statuses=TICKET_STATUS)


# ---- staff: orders ----
@staff.get("/orders")
@staff_required("orders_view")
def order_list():
    state, q = _arg("state"), _arg("q")
    if state not in ORDER_STATES:
        state = ""
    try:
        total = count_staff_orders(state, q)
        page, pages = _paginate(total)
        items = list_staff_orders(state, q, page) if total else []
    except Exception:
        return _db_error("Staff order list failed")
    return render_page(
        "staff_orders", items=items, state=state, q=q, total=total, page_number=page,
        pages=pages, args=_clean_args(state=state, q=q), pager_endpoint="staff.order_list",
    )


@staff.get("/orders/<int:order_id>")
@staff_required("orders_view")
def order_detail(order_id: int):
    try:
        item = get_staff_order(order_id)
    except Exception:
        return _db_error("Staff order detail failed")
    if item is None:
        abort(404)
    return render_page(
        "staff_order_detail", item=item, can_manage="orders_manage" in _staff_caps(),
        order_next=ORDER_TRANSITIONS.get(item["state"], ()),
        payment_next=PAYMENT_TRANSITIONS.get(item["payment_state"], ()),
    )


@staff.post("/orders/<int:order_id>/state")
@staff_required("orders_manage")
def order_set_state(order_id: int):
    try:
        update_order_state(order_id, request.form.get("new_state", ""), _employee_id())
    except LookupError:
        abort(404)
    except StaffError as error:
        flash(str(error), "error")
    except Exception:
        current_app.logger.exception("Order state update failed")
        flash("Chưa thể cập nhật trạng thái. Vui lòng thử lại.", "error")
    else:
        flash(f"Đã cập nhật trạng thái đơn #{order_id}.", "success")
    return redirect(url_for("staff.order_detail", order_id=order_id))


@staff.post("/orders/<int:order_id>/payment")
@staff_required("orders_manage")
def order_set_payment(order_id: int):
    try:
        update_payment_state(order_id, request.form.get("new_state", ""))
    except LookupError:
        abort(404)
    except StaffError as error:
        flash(str(error), "error")
    except Exception:
        current_app.logger.exception("Payment state update failed")
        flash("Chưa thể cập nhật thanh toán. Vui lòng thử lại.", "error")
    else:
        flash(f"Đã cập nhật thanh toán đơn #{order_id}.", "success")
    return redirect(url_for("staff.order_detail", order_id=order_id))


# ---- staff: customers ----
@staff.get("/customers")
@staff_required("customers")
def customers():
    q = _arg("q")
    try:
        total = count_customers(q)
        page, pages = _paginate(total)
        items = list_customers(q, page) if total else []
    except Exception:
        return _db_error("Customer lookup failed")
    return render_page(
        "staff_customers", items=items, q=q, total=total, page_number=page, pages=pages,
        args=_clean_args(q=q), pager_endpoint="staff.customers",
    )


# ---- staff: support tickets ----

@staff.get("/tickets")
@staff_required("tickets")
def tickets():
    status = _arg("status")
    status = status if status in TICKET_STATUS else ""
    try:
        with _cursor() as cursor:
            rows = cursor.execute(
                "SELECT TOP (100) t.ticketID, c.fullName, c.phone, t.orderID, t.ticketType, t.content, "
                "t.priority, t.status, t.forwardedTo, t.resolution, t.createdAt "
                "FROM SUPPORT_TICKET AS t JOIN CUSTOMER AS c ON c.customerID = t.customerID "
                "WHERE (? = '' OR t.status = ?) ORDER BY t.createdAt DESC", (status, status),
            ).fetchall()
    except Exception:
        return _db_error("Ticket list failed")
    try:
        tickets_with_messages = []
        messages_by_ticket: dict[int, list[dict[str, Any]]] = {int(row[0]): [] for row in rows}
        ticket_ids = list(messages_by_ticket)
        if ticket_ids:
            marks = ",".join("?" for _ in ticket_ids)
            with _cursor() as cursor:
                message_rows = cursor.execute(
                    "SELECT ticketID, messageID, senderType, senderID, message, createdAt "
                    f"FROM SUPPORT_TICKET_MESSAGE WHERE ticketID IN ({marks}) "
                    "ORDER BY ticketID, createdAt, messageID", ticket_ids,
                ).fetchall()
            for message_row in message_rows:
                messages_by_ticket[int(message_row[0])].append({
                    "id": message_row[1], "sender_type": message_row[2], "sender_id": message_row[3],
                    "message": message_row[4], "created_at": message_row[5],
                })
        for row in rows:
            tickets_with_messages.append({"id": row[0], "name": row[1], "phone": row[2], "order_id": row[3],
                "type": TICKET_TYPES.get(row[4], row[4]), "content": row[5], "priority": row[6],
                "status": row[7], "forward": row[8] or "", "resolution": row[9], "created_at": row[10],
                "messages": messages_by_ticket[int(row[0])]})
    except Exception:
        return _db_error("Ticket conversation lookup failed")
    return render_page("staff_tickets", rows=tickets_with_messages, status=status,
                       statuses=TICKET_STATUS, forwards=TICKET_FORWARD)


@staff.post("/tickets/<int:ticket_id>")
@staff_required("tickets")
def ticket_update(ticket_id: int):
    status = request.form.get("status", "")
    forward = request.form.get("forward", "")
    note = request.form.get("note", "").strip()[:500]
    if status not in TICKET_STATUS or forward not in TICKET_FORWARD or (status == "Forwarded" and not forward):
        flash("Chọn trạng thái hợp lệ (chuyển tiếp thì phải chọn nơi nhận).", "error")
        return redirect(url_for("staff.tickets"))
    try:
        with _cursor(commit=True) as cursor:
            cursor.execute(
                "UPDATE SUPPORT_TICKET SET status = ?, forwardedTo = ?, resolution = COALESCE(?, resolution), "
                "handlerID = ?, handlerRole = 'CustomerCare', "
                "closedAt = CASE WHEN ? = 'Closed' THEN SYSDATETIME() ELSE NULL END WHERE ticketID = ?",
                (status, forward or None, note or None, session["profile_id"], status, ticket_id),
            )
            if cursor.rowcount != 1:
                raise LookupError("Ticket not found")
            cursor.execute(
                "INSERT INTO SUPPORT_TICKET_LOG (ticketID, newStatus, note, employeeID) VALUES (?, ?, ?, ?)",
                (ticket_id, status, note or None, session["profile_id"]),
            )
    except LookupError:
        abort(404)
    except Exception:
        current_app.logger.exception("Ticket update failed")
        flash("Chưa thể cập nhật phiếu.", "error")
    else:
        flash(f"Đã cập nhật phiếu #{ticket_id}.", "success")
    return redirect(url_for("staff.tickets"))


@staff.post("/tickets/<int:ticket_id>/reply")
@staff_required("tickets")
def ticket_reply(ticket_id: int):
    message = request.form.get("message", "").strip()
    if not message or len(message) > 2000:
        flash("Phản hồi cần từ 1 đến 2.000 ký tự.", "error")
        return redirect(url_for("staff.tickets"))
    try:
        with _cursor(commit=True) as cursor:
            row = cursor.execute("SELECT status FROM SUPPORT_TICKET WHERE ticketID = ?", (ticket_id,)).fetchone()
            if row is None:
                raise LookupError("Ticket not found")
            if row[0] == "Closed":
                flash("Phiếu đã đóng, không thể gửi thêm phản hồi.", "error")
                return redirect(url_for("staff.tickets"))
            cursor.execute(
                "INSERT INTO SUPPORT_TICKET_MESSAGE (ticketID, senderType, senderID, message, createdAt) "
                "VALUES (?, ?, ?, ?, SYSDATETIME())",
                (ticket_id, "Admin" if session.get("role") == "admin" else "Employee",
                 session["profile_id"], message),
            )
            if row[0] in ("Open", "Resolved"):
                cursor.execute("UPDATE SUPPORT_TICKET SET status = 'InProgress' WHERE ticketID = ?", (ticket_id,))
    except LookupError:
        abort(404)
    except Exception:
        current_app.logger.exception("Staff ticket reply failed")
        flash("Chưa thể gửi phản hồi.", "error")
    else:
        flash(f"Đã gửi phản hồi cho phiếu #{ticket_id}.", "success")
    return redirect(url_for("staff.tickets"))


# ---- staff: templates ----
def _template_values(source: Any) -> dict[str, str]:
    return {
        "name": source.get("name", "").strip(), "product_id": source.get("product_id", "").strip(),
        "price": source.get("price", "").strip(), "info": source.get("info", "").strip(),
        "layout": source.get("layout", "").strip(), "size": source.get("size", "").strip(),
    }


def _validate_template(values: dict[str, str], products: list[dict[str, Any]]) -> list[str]:
    errors = []
    if not values["name"] or len(values["name"]) > 100:
        errors.append("Tên mẫu là bắt buộc và tối đa 100 ký tự.")
    if not values["product_id"].isdigit() or int(values["product_id"]) not in {p["id"] for p in products}:
        errors.append("Vui lòng chọn loại sản phẩm hợp lệ.")
    if not values["price"].isdigit() or int(values["price"]) > 999_999_999_999:
        errors.append("Giá cơ bản phải là số nguyên không âm (VNĐ).")
    if len(values["info"]) > 500:
        errors.append("Mô tả tối đa 500 ký tự.")
    if values["layout"] and not _LAYOUT.fullmatch(values["layout"]):
        errors.append("Mã bố cục chỉ gồm chữ không dấu, số, gạch dưới hoặc gạch ngang.")
    if values["size"] and not _TEMPLATE_SIZE.fullmatch(values["size"]):
        errors.append("Kích thước phải có dạng 90x54mm hoặc A5.")
    return errors


def _template_form(template_id: int | None):
    try:
        products = product_type_options()
        existing = get_staff_template(template_id) if template_id else None
    except Exception:
        return _db_error("Template form load failed")
    if template_id and existing is None:
        abort(404)
    is_admin = session.get("role") == "admin"

    def show(values: dict[str, str], status: int = 200):
        return render_page(
            "staff_template_form", values=values, item=existing, products=products,
            is_admin=is_admin,
        ), status

    if request.method == "GET":
        content = existing["content"] if existing else {}
        return show({
            "name": existing["name"] if existing else "",
            "product_id": str(existing["product_id"]) if existing else "",
            "price": str(int(existing["price"])) if existing else "0",
            "info": existing["info"] if existing else "",
            "layout": str(content.get("layout", "")), "size": str(content.get("size", "")),
        })

    values = _template_values(request.form)
    errors = _validate_template(values, products)
    upload = request.files.get("image")
    new_image = None
    if not errors and upload is not None and upload.filename:
        try:
            raw = upload.stream.read(_MAX_TEMPLATE_IMAGE_BYTES + 1)
            new_image = store_template_image(raw)
        except StaffError as error:
            errors.append(str(error))
        except OSError:
            current_app.logger.exception("Template image write failed")
            errors.append("Chưa thể lưu ảnh mẫu. Vui lòng thử lại.")
    if errors:
        for error in errors:
            flash(error, "error")
        return show(values, 400)

    content = dict(existing["content"]) if existing else {}
    for key in ("layout", "size"):
        if values[key]:
            content[key] = values[key]
        else:
            content.pop(key, None)
    if not is_admin:  # nhân viên tạo/sửa: chờ admin duyệt lại
        approval, active = "Pending", False
    elif existing is None:
        approval, active = "Approved", True
    else:
        approval, active = existing["approval"], existing["active"]
    try:
        saved_id = save_template(
            template_id, name=values["name"], product_id=int(values["product_id"]),
            price=int(values["price"]), info=values["info"],
            image_url=new_image or (existing["image_url"] if existing else None),
            content=content, approval=approval, active=active,
        )
    except LookupError:
        remove_template_image(new_image)
        abort(404)
    except Exception:
        remove_template_image(new_image)
        current_app.logger.exception("Template save failed")
        flash("Chưa thể lưu mẫu. Vui lòng thử lại sau.", "error")
        return show(values, 503)
    if approval == "Pending":
        flash(f"Đã lưu mẫu #{saved_id}. Mẫu sẽ hiển thị cho khách sau khi quản trị viên duyệt.", "success")
    else:
        flash(f"Đã lưu mẫu #{saved_id}.", "success")
    return redirect(url_for("staff.templates"))


@staff.get("/templates")
@staff_required("templates")
def templates():
    status, q, product_id = _arg("status"), _arg("q"), _int_arg("product")
    if status not in APPROVAL_LABELS:
        status = ""
    try:
        products = product_type_options()
        total = count_staff_templates(status, product_id, q)
        page, pages = _paginate(total)
        items = list_staff_templates(status, product_id, q, page) if total else []
    except Exception:
        return _db_error("Staff template list failed")
    return render_page(
        "staff_templates", items=items, products=products, status=status, product_id=product_id,
        q=q, total=total, page_number=page, pages=pages, is_admin=session.get("role") == "admin",
        args=_clean_args(status=status, product=product_id, q=q), pager_endpoint="staff.templates",
    )


@staff.route("/templates/new", methods=["GET", "POST"])
@staff_required("templates")
def template_new():
    return _template_form(None)


@staff.route("/templates/<int:template_id>/edit", methods=["GET", "POST"])
@staff_required("templates")
def template_edit(template_id: int):
    return _template_form(template_id)


@staff.post("/templates/<int:template_id>/delete")
@staff_required("templates")
def template_delete(template_id: int):
    try:
        delete_template(template_id)
    except LookupError:
        abort(404)
    except StaffError as error:
        flash(str(error), "error")
    except Exception:
        current_app.logger.exception("Template delete failed")
        flash("Chưa thể xóa mẫu. Vui lòng thử lại.", "error")
    else:
        flash("Đã ngừng sử dụng mẫu.", "success")
    return redirect(url_for("staff.templates"))


# ---- admin: template review ----
@staff.post("/templates/<int:template_id>/review")
@role_required("admin")
def template_review(template_id: int):
    try:
        review_template(template_id, request.form.get("decision", ""),
                        request.form.get("note", "").strip()[:500])
    except LookupError:
        abort(404)
    except StaffError as error:
        flash(str(error), "error")
    except Exception:
        current_app.logger.exception("Template review failed")
        flash("Chưa thể lưu quyết định duyệt. Vui lòng thử lại.", "error")
    else:
        flash("Đã lưu quyết định duyệt mẫu.", "success")
    return redirect(url_for("staff.templates", status="Pending"))


# ---- admin: prices ----
@admin_bp.get("/prices")
@role_required("admin")
def prices():
    product_id, q = _int_arg("product"), _arg("q")
    try:
        products = product_type_options()
        total = count_staff_templates("", product_id, q)
        page, pages = _paginate(total)
        items = list_staff_templates("", product_id, q, page) if total else []
    except Exception:
        return _db_error("Price list failed")
    return render_page(
        "admin_prices", items=items, products=products, product_id=product_id, q=q, total=total,
        page_number=page, pages=pages, args=_clean_args(product=product_id, q=q),
        pager_endpoint="admin.prices",
    )


@admin_bp.post("/prices/<int:template_id>")
@role_required("admin")
def price_update(template_id: int):
    raw = request.form.get("price", "").strip()
    if not raw.isdigit() or int(raw) > 999_999_999_999:
        flash("Giá phải là số nguyên không âm (VNĐ).", "error")
    else:
        try:
            update_template_price(template_id, int(raw))
        except LookupError:
            abort(404)
        except Exception:
            current_app.logger.exception("Price update failed")
            flash("Chưa thể lưu giá. Vui lòng thử lại.", "error")
        else:
            flash(f"Đã cập nhật giá mẫu #{template_id}.", "success")
    return _back(url_for("admin.prices"))


# ---- admin: accounts ----
@admin_bp.get("/accounts")
@role_required("admin")
def accounts():
    role, status, q = _arg("role"), _arg("status"), _arg("q")
    if role not in {"Customer", "Admin", *STAFF_ROLES.values()}:
        role = ""
    if status not in {"active", "locked"}:
        status = ""
    try:
        total = count_accounts(role, status, q)
        page, pages = _paginate(total)
        items = list_accounts(role, status, q, page) if total else []
    except Exception:
        return _db_error("Account list failed")
    return render_page(
        "admin_accounts", items=items, role=role, status=status, q=q, total=total,
        page_number=page, pages=pages, args=_clean_args(role=role, status=status, q=q),
        pager_endpoint="admin.accounts", me=session["account_id"],
    )


def _account_errors(values: dict[str, str], role: str, creating: bool) -> list[str]:
    errors = []
    if not values["full_name"] or len(values["full_name"]) > 100:
        errors.append("Họ tên là bắt buộc và tối đa 100 ký tự.")
    if len(values["phone"]) > 15:
        errors.append("Số điện thoại tối đa 15 ký tự.")
    if role == "employee" and not values["phone"]:
        errors.append("Số điện thoại là bắt buộc với nhân viên.")
    if len(values["address"]) > (255 if role == "employee" else 300):
        errors.append("Địa chỉ vượt quá độ dài cho phép.")
    if len(values["position"]) > 50:
        errors.append("Chức vụ tối đa 50 ký tự.")
    if creating:
        if not _USERNAME.fullmatch(values["username"]):
            errors.append("Tên đăng nhập cần 3–50 ký tự: chữ không dấu, số, dấu chấm, gạch dưới hoặc gạch ngang.")
        if len(values["email"]) > 100 or not _EMAIL.fullmatch(values["email"]):
            errors.append("Email không hợp lệ hoặc vượt quá 100 ký tự.")
    password = values["password"]
    if creating or password:
        password_error = password_policy_error(password)
        if password_error:
            errors.append(password_error)
    return errors


@admin_bp.route("/accounts/new", methods=["GET", "POST"])
@role_required("admin")
def account_new():
    values = {k: "" for k in ("username", "full_name", "email", "phone", "address", "position", "password")}
    values["role"] = "employee"
    if request.method == "POST":
        for key in values:
            values[key] = request.form.get(key, "") if key == "password" else request.form.get(key, "").strip()
        values["role"] = values["role"].lower()
        values["email"] = values["email"].lower()
        errors = _account_errors(values, "employee" if values["role"] in STAFF_ROLES else values["role"], creating=True)
        if values["role"] not in _VALID_ROLES:
            errors.append("Vai trò không hợp lệ.")
        if errors:
            for error in errors:
                flash(error, "error")
            values["password"] = ""
            return render_page("admin_account_form", values=values, account=None, positions=_STANDARD_POSITIONS), 400
        try:
            created = create_account(
                username=values["username"], email=values["email"], full_name=values["full_name"],
                phone=values["phone"] or None, address=values["address"] or None,
                position=values["position"] or None, password=values["password"], role=values["role"],
            )
        except Exception:
            current_app.logger.exception("Admin account creation failed")
            flash("Chưa thể tạo tài khoản. Vui lòng thử lại sau.", "error")
            values["password"] = ""
            return render_page("admin_account_form", values=values, account=None, positions=_STANDARD_POSITIONS), 503
        if not created:
            flash("Email hoặc tên đăng nhập này đã được sử dụng.", "error")
            values["password"] = ""
            return render_page("admin_account_form", values=values, account=None, positions=_STANDARD_POSITIONS), 409
        flash("Đã tạo tài khoản.", "success")
        return redirect(url_for("admin.accounts"))
    return render_page("admin_account_form", values=values, account=None, positions=_STANDARD_POSITIONS)


@admin_bp.route("/accounts/<int:account_id>/edit", methods=["GET", "POST"])
@role_required("admin")
def account_edit(account_id: int):
    try:
        account = get_account(account_id)
    except Exception:
        return _db_error("Account load failed")
    if account is None:
        abort(404)
    role = account["role"].lower()
    role = "employee" if role in STAFF_ROLES else role
    values = {
        "full_name": account["full_name"], "phone": account["phone"], "address": account["address"],
        "position": account["position"], "password": "",
    }
    if request.method == "POST":
        for key in values:
            values[key] = request.form.get(key, "") if key == "password" else request.form.get(key, "").strip()
        errors = _account_errors(values, role, creating=False)
        if errors:
            for error in errors:
                flash(error, "error")
            values["password"] = ""
            return render_page("admin_account_form", values=values, account=account, positions=_STANDARD_POSITIONS), 400
        try:
            update_account(
                account_id, full_name=values["full_name"], phone=values["phone"] or None,
                address=values["address"] or None, position=values["position"] or None,
                new_password=values["password"],
            )
        except LookupError:
            abort(404)
        except Exception:
            current_app.logger.exception("Account update failed")
            flash("Chưa thể lưu tài khoản. Vui lòng thử lại.", "error")
            values["password"] = ""
            return render_page("admin_account_form", values=values, account=account, positions=_STANDARD_POSITIONS), 503
        flash("Đã cập nhật tài khoản.", "success")
        return redirect(url_for("admin.accounts"))
    return render_page("admin_account_form", values=values, account=account, positions=_STANDARD_POSITIONS)


@admin_bp.post("/accounts/<int:account_id>/active")
@role_required("admin")
def account_active(account_id: int):
    active = request.form.get("active") == "1"
    try:
        set_account_active(account_id, active, session["account_id"])
    except LookupError:
        abort(404)
    except StaffError as error:
        flash(str(error), "error")
    except Exception:
        current_app.logger.exception("Account lock toggle failed")
        flash("Chưa thể đổi trạng thái tài khoản. Vui lòng thử lại.", "error")
    else:
        flash("Đã mở khóa tài khoản." if active else "Đã khóa tài khoản.", "success")
    return _back(url_for("admin.accounts"))


@admin_bp.post("/accounts/<int:account_id>/delete")
@role_required("admin")
def account_delete(account_id: int):
    try:
        delete_account(account_id, session["account_id"])
    except LookupError:
        abort(404)
    except StaffError as error:
        flash(str(error), "error")
    except Exception:
        current_app.logger.exception("Account delete failed")
        flash("Chưa thể xóa tài khoản. Hãy khóa tài khoản thay vì xóa.", "error")
    else:
        flash("Đã xóa tài khoản.", "success")
    return redirect(url_for("admin.accounts"))


# ---- admin: reports ----
def _date_arg(name: str) -> date | None:
    try:
        return date.fromisoformat(request.args.get(name, ""))
    except ValueError:
        return None


@admin_bp.get("/stats")
@role_required("admin")
def stats():
    today = date.today()
    year, month = today.year, today.month - 11
    if month < 1:
        year, month = year - 1, month + 12
    start = _date_arg("from") or date(year, month, 1)
    end = _date_arg("to") or today
    if start > end:
        start, end = end, start
    if (end - start).days > 1100:
        start = end - timedelta(days=1100)
    try:
        report = build_report(start, end)
    except Exception:
        return _db_error("Report build failed")
    return render_page("admin_stats", report=report, start=start, end=end)

# --- Application setup ---
csrf = CSRFProtect()

def _as_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}

def create_app() -> Flask:
    load_dotenv()
    secret_key = os.getenv("FLASK_SECRET_KEY", "").strip()
    if len(secret_key) < 32 or secret_key.lower() in {"change-me", "replace-with-random-value", "development"}:
        raise RuntimeError("Set FLASK_SECRET_KEY to a random secret of at least 32 characters in .env.")
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secret_key,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=_as_bool("SESSION_COOKIE_SECURE", False),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        MAX_CONTENT_LENGTH=12_000_000,
        WTF_CSRF_ENABLED=True,
        EMPLOYEE_REGISTRATION_CODE=os.getenv("EMPLOYEE_REGISTRATION_CODE", "").strip(),
        ADMIN_REGISTRATION_CODE=os.getenv("ADMIN_REGISTRATION_CODE", "").strip(),
    )
    csrf.init_app(app)
    csrf.exempt(sepay_webhook)  # SePay xác thực bằng API Key
    app.jinja_env.globals.update(
        ORDER_STATE_LABELS=ORDER_STATE_LABELS, PAYMENT_LABELS=PAYMENT_LABELS,
        APPROVAL_LABELS=APPROVAL_LABELS, ORDER_STATES=ORDER_STATES,
        deposit_amount=deposit_amount, DEPOSIT_PERCENT=DEPOSIT_PERCENT,
        ONLINE_PAYMENT_METHOD=ONLINE_PAYMENT_METHOD, sepay_qr=sepay_qr, BANK_INFO=bank_info(), bank_qr_url=bank_qr_url,
        CONTACT=contact_info(), zalo_link=zalo_link,
        is_pickup=is_pickup, order_state_label=order_state_label, SHOP_ADDRESS=shop_address(),
    )
    app.jinja_env.filters["money"] = lambda value: "{:,.0f} ₫".format(value or 0)
    app.jinja_env.filters["dt"] = lambda value: value.strftime("%d/%m/%Y %H:%M") if hasattr(value, "strftime") else (value or "")
    for blueprint in (auth, catalog, account_bp, designs, cart, orders, support, staff, admin_bp):
        app.register_blueprint(blueprint)

    @app.get("/")
    def index():
        if session.get("role") == "employee":
            return redirect(url_for("auth.employee_home"))
        if session.get("role") == "admin":
            return redirect(url_for("auth.admin_home"))
        return redirect(url_for("catalog.index"))

    @app.get("/dashboard")
    @role_required("customer")
    def dashboard():
        return render_page(
            "dashboard",
            customer_name=session.get("customer_name", "Kh\u00e1ch h\u00e0ng"),
            customer_email=session["customer_email"],
        )

    @app.errorhandler(403)
    def forbidden(_error):
        return render_page("error_403"), 403

    return app