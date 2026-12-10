import hashlib
import io
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

import pandas as pd
import streamlit as st
from PIL import Image


DB_PATH = "incident_tracker.db"
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
ALLOWED_EXTENSIONS = {".log", ".txt", ".csv", ".json", ".png", ".jpg", ".jpeg"}

SUSPICION_LEVELS = [
    "Unreviewed",
    "No suspicious activity observed",
    "Low",
    "Medium",
    "High",
]

STATUSES = ["Unassigned", "In progress", "Complete"]

REVIEW_CUES = {
    "failed password": "Authentication failure keyword",
    "authentication failure": "Authentication failure keyword",
    "accepted password": "Successful SSH authentication keyword",
    "sudo": "Privilege escalation command keyword",
    "authorized_keys": "SSH key persistence keyword",
    "cron": "Scheduled task keyword",
    "systemd": "Service activity keyword",
    "useradd": "Account creation keyword",
    "setuid": "Set-UID permission keyword",
    "permission denied": "Permission error keyword",
}


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


@contextmanager
def database():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database():
    with database() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS team_members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                file_path TEXT DEFAULT '',
                log_type TEXT DEFAULT '',
                contents TEXT DEFAULT '',
                important_info TEXT DEFAULT '',
                evidence_location TEXT DEFAULT '',
                what_is_happening TEXT DEFAULT '',
                description TEXT DEFAULT '',
                analyst TEXT DEFAULT '',
                analysis_focus TEXT DEFAULT '',
                findings TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Unassigned',
                suspicion_level TEXT NOT NULL DEFAULT 'Unreviewed',
                date_added TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(project_id) REFERENCES projects(id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS evidence_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entry_id INTEGER NOT NULL,
                original_name TEXT NOT NULL,
                media_type TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                file_bytes BLOB NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(entry_id) REFERENCES entries(id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS entry_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entry_id INTEGER NOT NULL,
                author TEXT NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(entry_id) REFERENCES entries(id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                record_type TEXT NOT NULL,
                record_id TEXT DEFAULT '',
                details TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )


def audit(connection, project_id, actor, action, record_type, record_id="", details=""):
    connection.execute(
        """
        INSERT INTO audit_events (
            project_id, actor, action, record_type, record_id, details, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            project_id,
            actor or "Unassigned",
            action,
            record_type,
            str(record_id),
            details,
            utc_now(),
        ),
    )


def get_projects():
    with database() as connection:
        return connection.execute(
            "SELECT * FROM projects ORDER BY created_at DESC"
        ).fetchall()


def create_project(name):
    with database() as connection:
        cursor = connection.execute(
            "INSERT INTO projects (name, created_at) VALUES (?, ?)",
            (name.strip(), utc_now()),
        )
        project_id = cursor.lastrowid
        audit(
            connection,
            project_id,
            "Project creator",
            "Created project",
            "project",
            project_id,
            name.strip(),
        )


def delete_project(project_id):
    with database() as connection:
        project = connection.execute(
            "SELECT name FROM projects WHERE id = ?",
            (project_id,),
        ).fetchone()

        if project:
            audit(
                connection,
                project_id,
                "Project manager",
                "Deleted project",
                "project",
                project_id,
                project["name"],
            )
            connection.execute("DELETE FROM projects WHERE id = ?", (project_id,))


def get_team_members():
    with database() as connection:
        rows = connection.execute(
            "SELECT name FROM team_members ORDER BY name COLLATE NOCASE"
        ).fetchall()
        return [row["name"] for row in rows]


def add_team_member(name):
    with database() as connection:
        cursor = connection.execute(
            "INSERT OR IGNORE INTO team_members (name, created_at) VALUES (?, ?)",
            (name.strip(), utc_now()),
        )
        if cursor.rowcount:
            audit(
                connection,
                None,
                name.strip(),
                "Added team member",
                "team member",
                details=name.strip(),
            )


def delete_team_member(name):
    with database() as connection:
        connection.execute("DELETE FROM team_members WHERE name = ?", (name,))
        audit(
            connection,
            None,
            name,
            "Removed team member",
            "team member",
            details=name,
        )


def clear_team_members():
    with database() as connection:
        connection.execute("DELETE FROM team_members")
        audit(
            connection,
            None,
            "Project manager",
            "Cleared team roster",
            "team roster",
        )


def get_entries(project_id):
    with database() as connection:
        return connection.execute(
            """
            SELECT *
            FROM entries
            WHERE project_id = ?
            ORDER BY date_added DESC, id DESC
            """,
            (project_id,),
        ).fetchall()


def prepare_upload(upload):
    raw = upload.getvalue()
    name = upload.name.replace("\\", "/").split("/")[-1]
    extension = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""

    if not raw:
        raise ValueError(f"{name}: the file is empty.")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise ValueError(f"{name}: each attachment must be 5 MB or smaller.")
    if extension not in ALLOWED_EXTENSIONS:
        raise ValueError(
            f"{name}: allowed file types are log, txt, csv, json, png, jpg, and jpeg."
        )

    if extension in {".png", ".jpg", ".jpeg"}:
        try:
            with Image.open(io.BytesIO(raw)) as image:
                image.verify()
        except Exception as exc:
            raise ValueError(f"{name}: this image could not be verified.") from exc

        media_type = "image/png" if extension == ".png" else "image/jpeg"
    else:
        try:
            raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{name}: text attachments must be UTF-8.") from exc

        media_type = {
            ".log": "text/plain",
            ".txt": "text/plain",
            ".csv": "text/csv",
            ".json": "application/json",
        }[extension]

    return {
        "name": name[:200],
        "extension": extension,
        "media_type": media_type,
        "bytes": raw,
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def save_entry(project_id, values, uploads, entry_id=None):
    with database() as connection:
        if entry_id is None:
            cursor = connection.execute(
                """
                INSERT INTO entries (
                    project_id, filename, file_path, log_type, contents,
                    important_info, evidence_location, what_is_happening,
                    description, analyst, analysis_focus, findings, status,
                    suspicion_level, date_added, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id,
                    values["filename"],
                    values["file_path"],
                    values["log_type"],
                    values["contents"],
                    values["important_info"],
                    values["evidence_location"],
                    values["what_is_happening"],
                    values["description"],
                    values["analyst"],
                    values["analysis_focus"],
                    values["findings"],
                    values["status"],
                    values["suspicion_level"],
                    utc_now(),
                    utc_now(),
                ),
            )
            entry_id = cursor.lastrowid
            action = "Created file entry"
        else:
            connection.execute(
                """
                UPDATE entries
                SET filename = ?, file_path = ?, log_type = ?, contents = ?,
                    important_info = ?, evidence_location = ?,
                    what_is_happening = ?, description = ?, analyst = ?,
                    analysis_focus = ?, findings = ?, status = ?,
                    suspicion_level = ?, updated_at = ?
                WHERE id = ? AND project_id = ?
                """,
                (
                    values["filename"],
                    values["file_path"],
                    values["log_type"],
                    values["contents"],
                    values["important_info"],
                    values["evidence_location"],
                    values["what_is_happening"],
                    values["description"],
                    values["analyst"],
                    values["analysis_focus"],
                    values["findings"],
                    values["status"],
                    values["suspicion_level"],
                    utc_now(),
                    entry_id,
                    project_id,
                ),
            )
            action = "Updated file entry"

        audit(
            connection,
            project_id,
            values["analyst"],
            action,
            "entry",
            entry_id,
            values["filename"],
        )

        for upload in uploads:
            connection.execute(
                """
                INSERT INTO evidence_files (
                    entry_id, original_name, media_type, size_bytes,
                    sha256, file_bytes, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    upload["name"],
                    upload["media_type"],
                    upload["size"],
                    upload["sha256"],
                    sqlite3.Binary(upload["bytes"]),
                    utc_now(),
                ),
            )
            audit(
                connection,
                project_id,
                values["analyst"],
                "Attached evidence file",
                "evidence file",
                entry_id,
                f"{upload['name']} SHA-256 {upload['sha256']}",
            )

    return entry_id


def delete_entry(project_id, entry_id):
    with database() as connection:
        row = connection.execute(
            "SELECT filename FROM entries WHERE id = ? AND project_id = ?",
            (entry_id, project_id),
        ).fetchone()
        if row:
            audit(
                connection,
                project_id,
                "Project member",
                "Deleted file entry",
                "entry",
                entry_id,
                row["filename"],
            )
            connection.execute(
                "DELETE FROM entries WHERE id = ? AND project_id = ?",
                (entry_id, project_id),
            )


def clear_project_entries(project_id):
    with database() as connection:
        count = connection.execute(
            "SELECT COUNT(*) AS total FROM entries WHERE project_id = ?",
            (project_id,),
        ).fetchone()["total"]
        audit(
            connection,
            project_id,
            "Project member",
            "Cleared project entries",
            "entries",
            details=f"{count} entries",
        )
        connection.execute("DELETE FROM entries WHERE project_id = ?", (project_id,))


def add_note(project_id, entry_id, author, note):
    with database() as connection:
        connection.execute(
            """
            INSERT INTO entry_notes (entry_id, author, note, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (entry_id, author or "Unassigned", note.strip(), utc_now()),
        )
        audit(
            connection,
            project_id,
            author,
            "Added investigation note",
            "entry note",
            entry_id,
        )


def get_attachments(entry_id):
    with database() as connection:
        return connection.execute(
            """
            SELECT *
            FROM evidence_files
            WHERE entry_id = ?
            ORDER BY created_at
            """,
            (entry_id,),
        ).fetchall()


def get_notes(entry_id):
    with database() as connection:
        return connection.execute(
            """
            SELECT *
            FROM entry_notes
            WHERE entry_id = ?
            ORDER BY created_at
            """,
            (entry_id,),
        ).fetchall()


def get_audit_events(project_id):
    with database() as connection:
        return connection.execute(
            """
            SELECT created_at, actor, action, record_type, record_id, details
            FROM audit_events
            WHERE project_id = ?
            ORDER BY created_at DESC
            LIMIT 500
            """,
            (project_id,),
        ).fetchall()


def parse_timestamp(line):
    iso_pattern = re.compile(
        r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}"
        r"(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b"
    )
    match = iso_pattern.search(line)

    if match:
        value = match.group(0)
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat()
        except ValueError:
            return value

    syslog_pattern = re.compile(
        r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
        r"\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
    )
    syslog_match = syslog_pattern.search(line)

    if syslog_match:
        value = syslog_match.group(0)
        try:
            parsed = datetime.strptime(
                f"{datetime.now().year} {value}",
                "%Y %b %d %H:%M:%S",
            ).replace(tzinfo=timezone.utc)
            return parsed.isoformat()
        except ValueError:
            return value

    return ""


def analyze_log(text, filename):
    events = []

    for line_number, line in enumerate(text.splitlines()[:50000], start=1):
        lowered = line.lower()
        cues = [
            description
            for keyword, description in REVIEW_CUES.items()
            if keyword in lowered
        ]
        timestamp = parse_timestamp(line)

        if timestamp or cues:
            events.append(
                {
                    "Timestamp": timestamp or "No timestamp parsed",
                    "Source file": filename,
                    "Line": line_number,
                    "Review cues": "; ".join(cues) or "Timestamped line",
                    "Log line": line[:500],
                }
            )

    return events


def home_page():
    st.title("Incident Log Investigation Workspace")
    st.write(
        "A portfolio demo for organizing investigation files, team assignments, "
        "evidence, notes, and log review."
    )

    track_column, analyze_column = st.columns(2)

    with track_column:
        st.subheader("Track files and team")
        st.write("Create project records, assign analysts, and organize evidence.")
        if st.button("Open File Tracker", type="primary"):
            st.session_state.page = "tracker"
            st.rerun()

    with analyze_column:
        st.subheader("Analyze logs")
        st.write("Create a line-by-line timeline with explainable keyword cues.")
        if st.button("Open Log Analyzer", type="primary"):
            st.session_state.page = "analyzer"
            st.rerun()


def project_sidebar():
    st.sidebar.title("Projects")

    with st.sidebar.form("create_project_form"):
        new_name = st.text_input("Create a project", max_chars=120)
        create_clicked = st.form_submit_button("Create project")

    if create_clicked:
        if new_name.strip():
            create_project(new_name)
            st.rerun()
        else:
            st.sidebar.error("Enter a project name.")

    projects = get_projects()
    if not projects:
        st.sidebar.info("Create a project to get started.")
        return None

    project_map = {row["id"]: row for row in projects}
    selected_id = st.sidebar.selectbox(
        "Current project",
        options=list(project_map),
        format_func=lambda project_id: project_map[project_id]["name"],
    )

    selected_project = project_map[selected_id]

    with st.sidebar.expander("Delete project"):
        st.warning("Deleting a project also deletes its entries and attachments.")
        confirm_delete = st.checkbox(
            f"Confirm delete: {selected_project['name']}",
            key=f"confirm_project_{selected_id}",
        )
        if confirm_delete and st.button(
            "Delete project",
            key=f"delete_project_{selected_id}",
        ):
            delete_project(selected_id)
            st.rerun()

    return selected_project


def manage_team():
    st.subheader("Team roster")
    st.caption(
        "Names are used for assignment and notes only. They do not sign people in."
    )

    with st.form("add_member_form"):
        new_member = st.text_input("Add a team member")
        add_clicked = st.form_submit_button("Add member")

    if add_clicked:
        if new_member.strip():
            add_team_member(new_member)
            st.success(f"Added {new_member.strip()}.")
            st.rerun()
        else:
            st.error("Enter a name.")

    members = get_team_members()
    if members:
        st.write("Current members: " + ", ".join(members))

        selected_member = st.selectbox("Select a member to remove", members)
        if st.button("Remove selected member"):
            delete_team_member(selected_member)
            st.rerun()

        confirm_clear = st.checkbox("Confirm clearing the whole team roster")
        if confirm_clear and st.button("Clear all team members"):
            clear_team_members()
            st.rerun()
    else:
        st.info("No team members yet. Records can still be assigned as Unassigned.")


def render_entry_form(project_id, members, entries):
    st.subheader("Add or edit an investigation record")

    mode = st.radio("Action", ["Add new entry", "Edit existing entry"], horizontal=True)
    edit_entry = None

    if mode == "Edit existing entry":
        if not entries:
            st.info("There are no entries to edit.")
            return

        entry_map = {row["id"]: row for row in entries}
        selected_entry_id = st.selectbox(
            "Choose an entry",
            options=list(entry_map),
            format_func=lambda entry_id: (
                f"{entry_map[entry_id]['filename']} "
                f"(#{entry_id})"
            ),
        )
        edit_entry = entry_map[selected_entry_id]

    current_analyst = edit_entry["analyst"] if edit_entry else "Unassigned"
    analyst_options = ["Unassigned"] + members
    if current_analyst not in analyst_options:
        analyst_options.append(current_analyst)

    def selected_index(options, value):
        return options.index(value) if value in options else 0

    status_value = edit_entry["status"] if edit_entry else "Unassigned"
    suspicion_value = edit_entry["suspicion_level"] if edit_entry else "Unreviewed"

    with st.form(f"entry_form_{edit_entry['id'] if edit_entry else 'new'}"):
        filename = st.text_input(
            "Log file name",
            value=edit_entry["filename"] if edit_entry else "",
        )
        file_path = st.text_input(
            "File path or source location",
            value=edit_entry["file_path"] if edit_entry else "",
            placeholder="Example: /var/log/auth.log",
        )
        log_type = st.text_input(
            "Log type or source",
            value=edit_entry["log_type"] if edit_entry else "",
        )
        contents = st.text_area(
            "What is in the file?",
            value=edit_entry["contents"] if edit_entry else "",
        )
        important_info = st.text_area(
            "Paste important log information",
            value=edit_entry["important_info"] if edit_entry else "",
        )
        evidence_location = st.text_input(
            "Source location (line number or timestamp)",
            value=edit_entry["evidence_location"] if edit_entry else "",
        )
        what_is_happening = st.text_area(
            "What do you think is happening?",
            value=edit_entry["what_is_happening"] if edit_entry else "",
        )
        description = st.text_area(
            "Description or why it may matter",
            value=edit_entry["description"] if edit_entry else "",
        )
        analyst = st.selectbox(
            "Assigned analyst",
            analyst_options,
            index=selected_index(analyst_options, current_analyst),
        )
        analysis_focus = st.text_area(
            "What should the analyst review?",
            value=edit_entry["analysis_focus"] if edit_entry else "",
        )
        findings = st.text_area(
            "Findings or notes",
            value=edit_entry["findings"] if edit_entry else "",
        )
        status = st.selectbox(
            "Status",
            STATUSES,
            index=selected_index(STATUSES, status_value),
        )
        suspicion_level = st.selectbox(
            "Analyst-assessed suspicion level",
            SUSPICION_LEVELS,
            index=selected_index(SUSPICION_LEVELS, suspicion_value),
        )
        uploaded_files = st.file_uploader(
            "Attach screenshots or log files",
            type=["log", "txt", "csv", "json", "png", "jpg", "jpeg"],
            accept_multiple_files=True,
            help="Maximum 5 MB per file. Attachments are stored in the local SQLite database.",
        )

        save_clicked = st.form_submit_button(
            "Save changes" if edit_entry else "Save file entry"
        )

    if save_clicked:
        if not filename.strip():
            st.error("Please enter a file name.")
            return

        try:
            prepared_uploads = [
                prepare_upload(upload) for upload in (uploaded_files or [])
            ]
        except ValueError as exc:
            st.error(str(exc))
            return

        values = {
            "filename": filename.strip(),
            "file_path": file_path.strip(),
            "log_type": log_type.strip(),
            "contents": contents.strip(),
            "important_info": important_info.strip(),
            "evidence_location": evidence_location.strip(),
            "what_is_happening": what_is_happening.strip(),
            "description": description.strip(),
            "analyst": analyst,
            "analysis_focus": analysis_focus.strip(),
            "findings": findings.strip(),
            "status": status,
            "suspicion_level": suspicion_level,
        }

        save_entry(
            project_id,
            values,
            prepared_uploads,
            edit_entry["id"] if edit_entry else None,
        )
        st.success("Entry saved.")
        st.rerun()


def tracker_page(project):
    if project is None:
        st.info("Create a project from the sidebar first.")
        return

    st.title(f"Track Files & Team — {project['name']}")
    manage_team()

    entries = get_entries(project["id"])
    render_entry_form(project["id"], get_team_members(), entries)

    st.divider()
    st.subheader("Investigation file list")

    search = st.text_input("Search entries")
    suspicion_filter = st.selectbox(
        "Filter by suspicion level",
        ["All"] + SUSPICION_LEVELS,
    )
    sort_option = st.selectbox(
        "Sort entries by",
        [
            "Date added (newest first)",
            "Date added (oldest first)",
            "Suspicion level (highest first)",
            "Suspicion level (lowest first)",
        ],
    )

    visible = []
    for row in get_entries(project["id"]):
        searchable = " ".join(
            [
                row["filename"],
                row["file_path"] or "",
                row["log_type"] or "",
                row["description"] or "",
                row["contents"] or "",
                row["important_info"] or "",
                row["analyst"] or "",
            ]
        ).casefold()

        if search.casefold() not in searchable:
            continue
        if suspicion_filter != "All" and row["suspicion_level"] != suspicion_filter:
            continue
        visible.append(row)

    level_order = {
        "Unreviewed": 0,
        "No suspicious activity observed": 1,
        "Low": 2,
        "Medium": 3,
        "High": 4,
    }

    if sort_option == "Date added (oldest first)":
        visible.sort(key=lambda row: row["date_added"])
    elif sort_option == "Suspicion level (highest first)":
        visible.sort(
            key=lambda row: level_order.get(row["suspicion_level"], -1),
            reverse=True,
        )
    elif sort_option == "Suspicion level (lowest first)":
        visible.sort(
            key=lambda row: level_order.get(row["suspicion_level"], -1)
        )
    else:
        visible.sort(key=lambda row: row["date_added"], reverse=True)

    summary = [
        {
            "File": row["filename"],
            "Source": row["log_type"],
            "Analyst": row["analyst"] or "Unassigned",
            "Status": row["status"],
            "Suspicion": row["suspicion_level"],
            "Date added (UTC)": row["date_added"],
        }
        for row in visible
    ]

    if summary:
        st.dataframe(pd.DataFrame(summary), hide_index=True, width="stretch")
        csv_data = pd.DataFrame(summary).to_csv(index=False).encode("utf-8")
        st.download_button(
            "Download visible entries as CSV",
            data=csv_data,
            file_name="investigation_entries.csv",
            mime="text/csv",
        )
    else:
        st.info("No entries match those filters.")

    for row in visible:
        with st.expander(
            f"{row['filename']} | {row['suspicion_level']} | {row['status']}"
        ):
            st.write(f"**Path/source:** {row['file_path']}")
            st.write(f"**Log type:** {row['log_type']}")
            st.write(f"**What is in the file:** {row['contents']}")
            st.write(f"**Important information:** {row['important_info']}")
            st.write(f"**Evidence location:** {row['evidence_location']}")
            st.write(f"**What may be happening:** {row['what_is_happening']}")
            st.write(f"**Description:** {row['description']}")
            st.write(f"**Assigned analyst:** {row['analyst'] or 'Unassigned'}")
            st.write(f"**Analysis focus:** {row['analysis_focus']}")
            st.write(f"**Findings:** {row['findings']}")
            st.write(f"**Date added (UTC):** {row['date_added']}")
            st.write(f"**Last updated (UTC):** {row['updated_at']}")

            attachments = get_attachments(row["id"])
            if attachments:
                st.markdown("**Attachments**")
                for attachment in attachments:
                    st.write(
                        f"{attachment['original_name']} — "
                        f"{attachment['size_bytes']} bytes — "
                        f"SHA-256 `{attachment['sha256']}`"
                    )
                    st.download_button(
                        "Download attachment",
                        data=bytes(attachment["file_bytes"]),
                        file_name=attachment["original_name"],
                        mime=attachment["media_type"],
                        key=f"download_{attachment['id']}",
                    )
                    if attachment["media_type"].startswith("image/"):
                        st.image(bytes(attachment["file_bytes"]))

            notes = get_notes(row["id"])
            if notes:
                st.markdown("**Investigation notes**")
                for note in notes:
                    st.write(
                        f"{note['created_at']} — {note['author']}: "
                        f"{note['note']}"
                    )

            with st.form(f"note_form_{row['id']}"):
                note_author = st.selectbox(
                    "Note author",
                    ["Unassigned"] + get_team_members(),
                    key=f"note_author_{row['id']}",
                )
                note_text = st.text_area(
                    "Add a note",
                    key=f"note_text_{row['id']}",
                )
                add_note_clicked = st.form_submit_button("Add note")

            if add_note_clicked:
                if note_text.strip():
                    add_note(project["id"], row["id"], note_author, note_text)
                    st.rerun()
                else:
                    st.error("Enter a note first.")

            confirm_delete = st.checkbox(
                "Confirm delete this entry",
                key=f"confirm_entry_delete_{row['id']}",
            )
            if confirm_delete and st.button(
                "Delete entry",
                key=f"delete_entry_{row['id']}",
            ):
                delete_entry(project["id"], row["id"])
                st.rerun()

    if get_entries(project["id"]):
        st.divider()
        confirm_clear = st.checkbox("Confirm clearing every entry in this project")
        if confirm_clear and st.button("Clear all project entries"):
            clear_project_entries(project["id"])
            st.rerun()

    with st.expander("Project audit history"):
        history = get_audit_events(project["id"])
        st.dataframe(
            pd.DataFrame([dict(event) for event in history]),
            hide_index=True,
            width="stretch",
        )


def analyzer_page(project):
    if project is None:
        st.info("Create a project from the sidebar first.")
        return

    st.title(f"Analyze Logs — {project['name']}")
    st.caption(
        "The timeline shows timestamps, source filenames, line numbers, and "
        "keyword review cues. A cue is not proof of malicious activity."
    )

    uploaded_log = st.file_uploader(
        "Upload a log file",
        type=["log", "txt", "csv", "json"],
        key="analyzer_upload",
    )
    pasted_text = st.text_area(
        "Or paste log text here",
        height=220,
        key="analyzer_paste",
    )

    if st.button("Analyze log", type="primary"):
        try:
            if uploaded_log:
                prepared = prepare_upload(uploaded_log)
                log_text = prepared["bytes"].decode("utf-8-sig")
                filename = prepared["name"]
            elif pasted_text.strip():
                log_text = pasted_text
                filename = "pasted_log.txt"
                raw = log_text.encode("utf-8")
                prepared = {
                    "name": filename,
                    "extension": ".txt",
                    "media_type": "text/plain",
                    "bytes": raw,
                    "size": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            else:
                st.error("Upload a log file or paste log text.")
                return

            if len(log_text.encode("utf-8")) > MAX_UPLOAD_BYTES:
                st.error("Log input must be 5 MB or smaller.")
                return

            st.session_state.last_analysis = {
                "filename": filename,
                "text": log_text,
                "prepared": prepared,
                "events": analyze_log(log_text, filename),
            }
        except ValueError as exc:
            st.error(str(exc))
            return

    result = st.session_state.get("last_analysis")
    if not result:
        return

    st.subheader("Timeline")
    st.write(
        f"Review cues found: **{len(result['events'])}** "
        f"from **{len(result['text'].splitlines())}** lines."
    )

    if result["events"]:
        st.dataframe(
            pd.DataFrame(result["events"]),
            hide_index=True,
            width="stretch",
        )
    else:
        st.info("No timestamps or configured keyword cues were found.")

    analyst_options = ["Unassigned"] + get_team_members()
    analyst = st.selectbox("Save analysis under analyst", analyst_options)

    if st.button("Save this log to the project tracker"):
        cue_summary = "; ".join(
            sorted(
                {
                    cue
                    for event in result["events"]
                    for cue in event["Review cues"].split("; ")
                    if cue and cue != "Timestamped line"
                }
            )
        )
        values = {
            "filename": result["filename"],
            "file_path": "Uploaded or pasted in Log Analyzer",
            "log_type": "Log analysis",
            "contents": f"{len(result['text'].splitlines())} lines analyzed.",
            "important_info": cue_summary,
            "evidence_location": "",
            "what_is_happening": "Review the timeline and original log lines.",
            "description": "Saved from the Log Analyzer.",
            "analyst": analyst,
            "analysis_focus": "Validate each timestamp and keyword cue against context.",
            "findings": f"{len(result['events'])} timeline rows generated.",
            "status": "In progress",
            "suspicion_level": "Unreviewed",
        }
        save_entry(project["id"], values, [result["prepared"]])
        st.success("Log and timeline summary saved to the project tracker.")
        st.session_state.last_analysis = None
        st.rerun()


initialize_database()

if "page" not in st.session_state:
    st.session_state.page = "home"

if st.session_state.page == "home":
    home_page()
else:
    if st.sidebar.button("← Home"):
        st.session_state.page = "home"
        st.rerun()

    selected_project = project_sidebar()

    if st.session_state.page == "tracker":
        tracker_page(selected_project)
    elif st.session_state.page == "analyzer":
        analyzer_page(selected_project)
    else:
        st.session_state.page = "home"
        st.rerun()d