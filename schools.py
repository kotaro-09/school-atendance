"""Persistent school directory; attendance databases live in separate directories."""
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from pathlib import Path

CODE = re.compile(r'^[a-z][a-z0-9-]{1,30}$')
EMAIL = re.compile(r'^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$')


def validate_email(value, required=False):
    value = value.strip().lower()
    if (required and not value) or (value and (len(value) > 254 or not EMAIL.fullmatch(value))):
        raise ValueError('登録担当者のメールアドレスを正しく入力してください。')
    return value


def registry(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(root / 'schools.db', timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute('''CREATE TABLE IF NOT EXISTS schools (
        code TEXT PRIMARY KEY, name TEXT NOT NULL, password_hash TEXT NOT NULL DEFAULT '',
        relay_url TEXT NOT NULL DEFAULT '', relay_token TEXT NOT NULL DEFAULT '',
        registrant_email TEXT NOT NULL DEFAULT '')''')
    if 'registrant_email' not in {row['name'] for row in conn.execute('PRAGMA table_info(schools)')}:
        conn.execute("ALTER TABLE schools ADD COLUMN registrant_email TEXT NOT NULL DEFAULT ''")
    conn.execute("INSERT OR IGNORE INTO schools(code,name) VALUES('default','サンプル学校')")
    conn.commit()
    return conn


def get(root, code):
    with registry(root) as conn:
        row = conn.execute('SELECT * FROM schools WHERE code=?', (code,)).fetchone()
    return dict(row) if row else None


def all_schools(root):
    with registry(root) as conn:
        return [dict(row) for row in conn.execute('SELECT code,name,registrant_email FROM schools ORDER BY code')]


def hash_password(password):
    if len(password) < 12:
        raise ValueError('パスワードは12文字以上にしてください。')
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)
    return salt.hex() + ':' + digest.hex()


def check_password(password, stored):
    try:
        salt, digest = stored.split(':', 1)
        actual = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1)
        return hmac.compare_digest(actual, bytes.fromhex(digest))
    except (ValueError, TypeError):
        return False


def create(root, code, name, password, registrant_email=''):
    if not CODE.fullmatch(code) or code == 'default':
        raise ValueError('学校コードは英小文字で始まる英小文字・数字・ハイフン2～31文字です。')
    if not name.strip() or len(name.strip()) > 100:
        raise ValueError('学校名を100文字以内で入力してください。')
    password_hash = hash_password(password)
    registrant_email = validate_email(registrant_email, required=True)
    with registry(root) as conn:
        try:
            conn.execute('INSERT INTO schools(code,name,password_hash,registrant_email) VALUES(?,?,?,?)',
                         (code, name.strip(), password_hash, registrant_email))
        except sqlite3.IntegrityError:
            raise ValueError('この学校コードはすでに使用されています。') from None


def update(root, code, name, password=None, relay_url=None, relay_token=None, registrant_email=None):
    if not name.strip() or len(name.strip()) > 100:
        raise ValueError('学校名を100文字以内で入力してください。')
    with registry(root) as conn:
        conn.execute('UPDATE schools SET name=? WHERE code=?', (name.strip(), code))
        if password:
            conn.execute('UPDATE schools SET password_hash=? WHERE code=?', (hash_password(password), code))
        if relay_url is not None:
            conn.execute('UPDATE schools SET relay_url=? WHERE code=?', (relay_url, code))
        if relay_token is not None:
            conn.execute('UPDATE schools SET relay_token=? WHERE code=?', (relay_token, code))
        if registrant_email is not None:
            conn.execute('UPDATE schools SET registrant_email=? WHERE code=?',
                         (validate_email(registrant_email, required=code != 'default'), code))


def school_dir(root, code):
    return Path(root) if code == 'default' else Path(root) / 'schools' / code
