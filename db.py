import sqlite3

def init_db():
    """
    Initialize the database and create the 'scans' table if it doesn't exist.
    This table will store all vulnerability scan results.
    """
    try:
        conn = sqlite3.connect("scans.db")  
        c = conn.cursor() 

        c.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT,
                timestamp TEXT,
                vulnerability TEXT,
                severity TEXT,
                evidence TEXT
            )
        """)

        conn.commit()
        conn.close()

        print("Database initialized successfully! Table 'scans' is ready.")

    except Exception as e:
        print(f"Error initializing database: {e}")


if __name__ == "__main__":
    init_db()
def save_finding(url, vuln_name, severity, evidence, timestamp):
    """
    Save a single vulnerability finding into the 'scans' table.
    """
    try:
        conn = sqlite3.connect("scans.db")
        c = conn.cursor()
        c.execute("""
            INSERT INTO scans (url, timestamp, vulnerability, severity, evidence)
            VALUES (?, ?, ?, ?, ?)
        """, (url, timestamp, vuln_name, severity, evidence))
        conn.commit()
        conn.close()
        print(f"Saved: {vuln_name} | {severity} for {url}")
    except Exception as e:
        print(f"Error saving to DB: {e}")
