# Student Placement and Recruitment Management System

    pip install -r requirements.txt
    python app.py        # http://localhost:5000

Deploy: push these files to GitHub, then Render > New > Blueprint.

Sample logins (password demo12345 unless ADMIN_PASSWORD / DEMO_PASSWORD were set before first run):
admin@sample.test (Admin), hr1@sample.test (Company), student100@sample.test (Student).
All seeded names and numbers are SAMPLE data. Set SEED_DEMO=0 for an empty system.

Email: set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM. Without SMTP_HOST, emails are only logged.

Layout: static/index.html (UI), app.py (API, validation, state machine, notifications), SQLite (records and history).
