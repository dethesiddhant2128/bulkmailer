import os
import random
import string
from flask import Flask, render_template, request, redirect, session, flash, g
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime, timedelta
from config import Config
from utils.email_sender import send_bulk_emails, send_otp_email
from utils.helpers import validate_email, parse_csv

# ── DB import (works for both PG and SQLite) ──
USE_PG = bool(os.getenv("DATABASE_URL"))
if USE_PG:
    from models.db import get_db, close_db, init_db
    PH = "%s"   # PostgreSQL placeholder
else:
    from models.db import get_db, close_db, init_db
    PH = "?"    # SQLite placeholder

app = Flask(__name__)
app.config.from_object(Config)

init_db()


# ---------------- DB TEARDOWN ---------------- #

@app.teardown_appcontext
def teardown_db(error):
    close_db(error)


# ---------------- HELPERS ---------------- #

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user' not in session:
            return redirect('/')
        return f(*args, **kwargs)
    return decorated


def generate_otp(length=6):
    return ''.join(random.choices(string.digits, k=length))


def qr(sql):
    """Replace ? with %s for PostgreSQL or keep ? for SQLite."""
    if USE_PG:
        return sql.replace("?", "%s")
    return sql


def db_exec(conn, sql, params=()):
    """Execute a query — handles both PG and SQLite cursor styles."""
    if USE_PG:
        cur = conn.cursor()
        cur.execute(qr(sql), params)
        return cur
    else:
        return conn.execute(sql, params)


def db_fetch(conn, sql, params=()):
    cur = db_exec(conn, sql, params)
    return cur.fetchone()


def db_fetchall(conn, sql, params=()):
    cur = db_exec(conn, sql, params)
    return cur.fetchall()


def db_commit(conn):
    if USE_PG:
        conn.commit()
    else:
        conn.commit()


# ---------------- AUTH ---------------- #

@app.route('/', methods=['GET', 'POST'])
def login():
    if 'user' in session:
        return redirect('/dashboard')

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            flash("Username and password are required.")
            return render_template("login.html")

        conn = get_db()
        user = db_fetch(conn, "SELECT * FROM users WHERE username = ?", (username,))

        if not user:
            flash("Invalid credentials.")
            return render_template("login.html")

        if not user['is_verified']:
            flash("Please verify your email before logging in.")
            return render_template("login.html")

        if check_password_hash(user['password'], password):
            session.clear()
            session['user'] = username
            session['email'] = user['email']
            return redirect('/dashboard')

        flash("Invalid credentials.")

    return render_template("login.html")


@app.route('/register', methods=['POST'])
def register():
    username = request.form.get('username', '').strip()
    email    = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')

    if not username or not email or not password:
        flash("All fields are required.")
        return redirect('/#register')

    if not validate_email(email):
        flash("Invalid email address.")
        return redirect('/#register')

    if len(password) < 8:
        flash("Password must be at least 8 characters.")
        return redirect('/#register')

    conn = get_db()
    existing = db_fetch(conn, "SELECT id FROM users WHERE username = ? OR email = ?", (username, email))
    if existing:
        flash("Username or email already taken.")
        return redirect('/#register')

    otp     = generate_otp()
    expires = (datetime.now() + timedelta(minutes=10)).strftime('%Y-%m-%d %H:%M:%S')

    db_exec(conn,
        "INSERT INTO otp_store (email, otp, username, password, expires_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (email) DO UPDATE SET otp=EXCLUDED.otp, username=EXCLUDED.username, password=EXCLUDED.password, expires_at=EXCLUDED.expires_at" if USE_PG else
        "INSERT OR REPLACE INTO otp_store (email, otp, username, password, expires_at) VALUES (?, ?, ?, ?, ?)",
        (email, otp, username, generate_password_hash(password), expires)
    )
    db_commit(conn)

    sent = send_otp_email(email, otp)
    if not sent:
        flash("Failed to send OTP. Please try again.")
        return redirect('/')

    session['pending_email'] = email
    flash(f"OTP sent to {email}. Check your inbox.")
    return redirect('/verify-otp')


@app.route('/verify-otp', methods=['GET', 'POST'])
def verify_otp():
    email = session.get('pending_email')
    if not email:
        return redirect('/')

    if request.method == 'POST':
        otp_entered = request.form.get('otp', '').strip()
        conn = get_db()
        record = db_fetch(conn, "SELECT * FROM otp_store WHERE email = ?", (email,))

        if not record:
            flash("OTP expired or invalid. Please register again.")
            return redirect('/')

        expires_at = datetime.strptime(record['expires_at'], '%Y-%m-%d %H:%M:%S')
        if datetime.now() > expires_at:
            db_exec(conn, "DELETE FROM otp_store WHERE email = ?", (email,))
            db_commit(conn)
            flash("OTP expired. Please register again.")
            session.pop('pending_email', None)
            return redirect('/')

        if record['otp'] != otp_entered:
            flash("Incorrect OTP. Please try again.")
            return render_template("verify_otp.html", email=email)

        db_exec(conn,
            "INSERT INTO users (username, email, password, is_verified) VALUES (?, ?, ?, 1)",
            (record['username'], email, record['password'])
        )
        db_exec(conn, "DELETE FROM otp_store WHERE email = ?", (email,))
        db_commit(conn)

        session.pop('pending_email', None)
        flash("Account created! You can now log in.")
        return redirect('/')

    return render_template("verify_otp.html", email=email)


@app.route('/resend-otp', methods=['POST'])
def resend_otp():
    email = session.get('pending_email')
    if not email:
        return redirect('/')

    conn = get_db()
    record = db_fetch(conn, "SELECT * FROM otp_store WHERE email = ?", (email,))

    if not record:
        flash("Session expired. Please register again.")
        return redirect('/')

    otp     = generate_otp()
    expires = (datetime.now() + timedelta(minutes=10)).strftime('%Y-%m-%d %H:%M:%S')

    db_exec(conn, "UPDATE otp_store SET otp = ?, expires_at = ? WHERE email = ?", (otp, expires, email))
    db_commit(conn)

    sent = send_otp_email(email, otp)
    flash("New OTP sent!" if sent else "Failed to resend OTP.")
    return redirect('/verify-otp')


@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')


# ---------------- DASHBOARD ---------------- #

@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db()
    user = session['user']

    total   = db_fetch(conn, "SELECT COUNT(*) as c FROM email_logs WHERE sent_by = ?", (user,))['c']
    success = db_fetch(conn, "SELECT COUNT(*) as c FROM email_logs WHERE sent_by = ? AND status = 'Success'", (user,))['c']
    failed  = db_fetch(conn, "SELECT COUNT(*) as c FROM email_logs WHERE sent_by = ? AND status = 'Failed'", (user,))['c']
    recent_activity = db_fetchall(conn,
        "SELECT email, subject, status, sent_at FROM email_logs WHERE sent_by = ? ORDER BY sent_at DESC LIMIT 5", (user,))

    return render_template("dashboard.html", total=total, success=success, failed=failed, recent_activity=recent_activity)


# ---------------- EMAIL SENDER ---------------- #

@app.route('/send', methods=['GET', 'POST'])
@login_required
def send_email():
    if request.method == 'POST':
        emails_raw = request.form.get('emails', '')
        subject    = request.form.get('subject', '').strip()
        message    = request.form.get('message', '').strip()

        if not subject or not message:
            flash("Subject and message are required.")
            return render_template("send_email.html")

        email_list = []
        invalid_list = []

        if emails_raw:
            import re
            for e in re.split(r'[,\s;]+', emails_raw):
                e = e.strip()
                if not e: continue
                (email_list if validate_email(e) else invalid_list).append(e)

        file = request.files.get('file')
        if file and file.filename:
            for e in parse_csv(file):
                if not e: continue
                (email_list if validate_email(e) else invalid_list).append(e)

        from utils.helpers import verify_domain_mx
        verified_list = []
        for e in email_list:
            if verify_domain_mx(e.split('@')[1]):
                verified_list.append(e)
            else:
                invalid_list.append(e)
        email_list = list(dict.fromkeys(verified_list))

        if invalid_list:
            flash(f"⚠ {len(invalid_list)} invalid address(es) skipped: {', '.join(invalid_list)}")

        conn = get_db()
        bounced_blocked, clean_list = [], []
        for e in email_list:
            if db_fetch(conn, "SELECT 1 FROM bounced_emails WHERE email = ?", (e.lower(),)):
                bounced_blocked.append(e)
            else:
                clean_list.append(e)
        email_list = clean_list
        if bounced_blocked:
            flash(f"🚫 {len(bounced_blocked)} previously bounced address(es) blocked: {', '.join(bounced_blocked)}")

        if not email_list:
            flash("No valid email addresses found.")
            return render_template("send_email.html")

        reply_to    = session.get('email')
        sender_name = f"{session['user']} via BulkMailer"
        results     = send_bulk_emails(email_list, subject, message, reply_to=reply_to, sender_name=sender_name)

        success_count = failed_count = 0
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        for result in results:
            if isinstance(result, dict):
                email_val, status_val = result.get('email', ''), result.get('status', 'Failed')
            elif isinstance(result, (tuple, list)) and len(result) >= 2:
                email_val, status_val = result[0], result[1]
            else:
                email_val, status_val = str(result), 'Failed'

            db_exec(conn,
                "INSERT INTO email_logs (email, subject, status, sent_at, sent_by) VALUES (?, ?, ?, ?, ?)",
                (email_val, subject, status_val, now, session['user'])
            )
            if status_val == 'Success': success_count += 1
            else: failed_count += 1

        db_commit(conn)
        flash(f"Done — {success_count} sent, {failed_count} failed.")
        return redirect('/dashboard')

    return render_template("send_email.html")


# ---------------- HISTORY ---------------- #

@app.route('/history')
@login_required
def history():
    conn = get_db()
    logs = db_fetchall(conn,
        "SELECT id, email, subject, status, sent_at FROM email_logs WHERE sent_by = ? ORDER BY sent_at DESC",
        (session['user'],))
    return render_template("history.html", logs=logs)


# ---------------- EXPORT HISTORY CSV ---------------- #

@app.route('/history/export')
@login_required
def export_history():
    import csv, io
    from flask import Response
    conn = get_db()
    logs = db_fetchall(conn,
        "SELECT email, subject, status, sent_at FROM email_logs WHERE sent_by = ? ORDER BY sent_at DESC",
        (session['user'],))
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Email', 'Subject', 'Status', 'Sent At'])
    for log in logs:
        writer.writerow([log['email'], log['subject'], log['status'], log['sent_at']])
    output.seek(0)
    return Response(output.getvalue(), mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename=bulkmailer_history_{session["user"]}.csv'})


# ---------------- DELETE HISTORY ---------------- #

@app.route('/history/delete', methods=['POST'])
@login_required
def delete_history():
    ids = request.form.getlist('ids')
    if not ids:
        flash("No records selected.")
        return redirect('/history')
    conn = get_db()
    placeholders = ','.join([PH] * len(ids))
    db_exec(conn,
        f"DELETE FROM email_logs WHERE id IN ({placeholders}) AND sent_by = {PH}",
        (*ids, session['user'])
    )
    db_commit(conn)
    flash(f"🗑 {len(ids)} record(s) deleted.")
    return redirect('/history')


# ---------------- EMAIL TEMPLATES ---------------- #

@app.route('/templates')
@login_required
def list_templates():
    conn = get_db()
    templates = db_fetchall(conn,
        "SELECT * FROM email_templates WHERE owner = ? ORDER BY created_at DESC",
        (session['user'],))
    return render_template("templates.html", templates=templates)


@app.route('/templates/save', methods=['POST'])
@login_required
def save_template():
    name    = request.form.get('name', '').strip()
    subject = request.form.get('subject', '').strip()
    body    = request.form.get('body', '').strip()

    if not name or not subject or not body:
        flash("All template fields are required.")
        return redirect('/templates')

    conn = get_db()
    now  = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    db_exec(conn,
        "INSERT INTO email_templates (owner, name, subject, body, created_at) VALUES (?, ?, ?, ?, ?)",
        (session['user'], name, subject, body, now))
    db_commit(conn)
    flash("✅ Template saved!")
    return redirect('/templates')


@app.route('/templates/delete/<int:tid>', methods=['POST'])
@login_required
def delete_template(tid):
    conn = get_db()
    db_exec(conn, "DELETE FROM email_templates WHERE id = ? AND owner = ?", (tid, session['user']))
    db_commit(conn)
    flash("🗑 Template deleted.")
    return redirect('/templates')


@app.route('/templates/load/<int:tid>')
@login_required
def load_template(tid):
    import json
    conn = get_db()
    t = db_fetch(conn, "SELECT subject, body FROM email_templates WHERE id = ? AND owner = ?", (tid, session['user']))
    if not t:
        return json.dumps({}), 404
    return json.dumps({'subject': t['subject'], 'body': t['body']})


# ---------------- SENDGRID WEBHOOK ---------------- #

@app.route('/webhook/sendgrid', methods=['POST'])
def sendgrid_webhook():
    events = request.get_json(force=True, silent=True)
    if not events:
        return 'OK', 200
    conn = get_db()
    now  = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    for event in events:
        event_type = event.get('event', '')
        email      = event.get('email', '').strip().lower()
        if not email: continue
        if event_type in ('bounce', 'blocked', 'invalid', 'spamreport'):
            reason = event.get('reason') or event.get('type') or event_type
            try:
                db_exec(conn,
                    "INSERT INTO bounced_emails (email, reason, bounced_at) VALUES (?, ?, ?) ON CONFLICT (email) DO NOTHING" if USE_PG else
                    "INSERT OR IGNORE INTO bounced_emails (email, reason, bounced_at) VALUES (?, ?, ?)",
                    (email, reason, now))
                db_exec(conn,
                    "UPDATE email_logs SET status = 'Bounced' WHERE email = ? AND status = 'Success'", (email,))
            except Exception as e:
                print(f"[Webhook Error] {e}")
    db_commit(conn)
    return 'OK', 200


@app.route('/bounced')
@login_required
def bounced_emails():
    conn = get_db()
    emails = db_fetchall(conn, "SELECT email, reason, bounced_at FROM bounced_emails ORDER BY bounced_at DESC")
    return render_template("bounced.html", emails=emails)


# ---------------- SETTINGS / CHANGE PASSWORD / DELETE ACCOUNT ---------------- #

@app.route('/settings')
@login_required
def settings():
    conn = get_db()
    user = db_fetch(conn, "SELECT username, email FROM users WHERE username = ?", (session['user'],))
    return render_template("settings.html", user=user)


@app.route('/change-password', methods=['POST'])
@login_required
def change_password():
    current = request.form.get('current_password', '')
    new_pw  = request.form.get('new_password', '')
    confirm = request.form.get('confirm_password', '')
    conn = get_db()
    user = db_fetch(conn, "SELECT * FROM users WHERE username = ?", (session['user'],))

    if not check_password_hash(user['password'], current):
        flash("❌ Current password is incorrect.")
        return redirect('/settings')
    if len(new_pw) < 8:
        flash("❌ New password must be at least 8 characters.")
        return redirect('/settings')
    if new_pw != confirm:
        flash("❌ New passwords do not match.")
        return redirect('/settings')

    db_exec(conn, "UPDATE users SET password = ? WHERE username = ?",
            (generate_password_hash(new_pw), session['user']))
    db_commit(conn)
    flash("✅ Password changed successfully!")
    return redirect('/settings')


@app.route('/delete-account', methods=['POST'])
@login_required
def delete_account():
    password = request.form.get('password', '')
    conn = get_db()
    user = db_fetch(conn, "SELECT * FROM users WHERE username = ?", (session['user'],))

    if not user or not check_password_hash(user['password'], password):
        flash("❌ Incorrect password. Account not deleted.")
        return redirect('/settings')

    username = session['user']
    db_exec(conn, "DELETE FROM email_logs WHERE sent_by = ?", (username,))
    db_exec(conn, "DELETE FROM bounced_emails WHERE email = ?", (user['email'],))
    db_exec(conn, "DELETE FROM users WHERE username = ?", (username,))
    db_commit(conn)
    session.clear()
    flash("Your account and all associated data have been permanently deleted.")
    return redirect('/')


# ---------------- RUN ---------------- #

if __name__ == "__main__":
    app.run(debug=False)