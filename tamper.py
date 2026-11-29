
import sqlite3

conn = sqlite3.connect("instance/securedocs.sqlite")

# Remove the protection trigger
conn.execute("DROP TRIGGER audit_no_update")

# Modify an existing audit record
conn.execute(
    "UPDATE audit_log SET username = ? WHERE id = 2",
    ("nobody",)
)

conn.commit()
conn.close()

print("Audit log tampered successfully!")
