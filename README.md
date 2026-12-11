# NCBI Student Council Election (Flask + SQLite)

## Run it
1. Install Python 3.9+ from python.org
2. In this folder: `pip install -r requirements.txt`
3. `python app.py`  then open http://127.0.0.1:5000
4. First run prints the **admin password** and 3 sample **registration codes** in the terminal.
   Lost them? Delete `voting.db` and run again.

## How it works
- Admin (ID `admin`) adds students to the roster and gets a one-time registration code for each.
- Student registers (ID + code + password), logs in, votes once, and sees results after the admin closes voting.
- Positions can need several picks (Admin > Positions > Picks). Voters must choose exactly that number in every position. Results highlight the winners (ties are flagged).
- Positions and candidates are locked once the first vote is cast.
- An older voting.db is upgraded automatically when you start the new version.

## Files
- `app.py` routes, database, security (one file, commented)
- `templates/` HTML pages (Jinja) | `static/style.css` design | `static/` photo and logo

## Revision ideas (for the team)
Login attempt limits, password reset by admin, edit candidates and photos, export results to CSV,
voting deadline by date/time, audit log, MySQL version, deploy online (HTTPS).

## New in this version
- Admin dashboard (Admin menu): stats, turnout bar, open/close voting, live standings, team totals, recent activity.
- Admin > Positions and candidates: add, edit, delete (locked after the first vote). Optional Team field per candidate.
- Admin > Students: add one by one or import a class list (.csv with columns student_id, name), reset an account, search.
- Exports: results CSV, student list CSV, database backup. Printable results page.
- Ballot shows progress and enables the review button only when every position is complete.
- Safer and faster: login lockout after 5 wrong tries, security headers, activity log, fewer database queries per page.
- An older voting.db upgrades automatically (adds the new columns and tables). Keep your voting.db when updating.
