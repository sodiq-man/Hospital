# CityCare Hospital Management System

A small full-stack web app to manage patients, doctors and appointments.

## Stack
- **Frontend:** HTML, CSS, JavaScript (`index.html`)
- **Backend:** Python standard library (`server.py`, `http.server`), REST API with JSON
- **Database:** SQLite (`hospital.db`, created automatically on first run)

## Run
```
python server.py
```
Open http://localhost:8000 and sign in as `admin` / `admin123`.
To use another admin password on the first run: set `ADMIN_PASSWORD` before starting.

## Features
- Login with server-side session (HttpOnly cookie), passwords stored hashed (PBKDF2)
- Add, edit, delete and search patients, doctors and appointments
- Deleting a patient or doctor also deletes their appointments (foreign keys)
- Input validation on the server, SQL queries use parameters

## API
| Method | Path | Purpose |
|---|---|---|
| POST | /api/login, /api/logout | Sign in / out |
| GET | /api/me | Current user |
| GET, POST | /api/patients, /api/doctors, /api/appointments | List / create |
| PUT, DELETE | /api/<resource>/<id> | Update / delete |

## Limits (honest notes)
- Single admin user, no roles. Sessions live in server memory and reset on restart.
- Runs over plain HTTP on localhost. A real deployment needs HTTPS and a production server.
