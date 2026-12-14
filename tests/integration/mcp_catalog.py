"""Connection-local test tables cannot reference regular tables via foreign keys."""
import re


def temporary_bindings(cur):
    cur.execute("SHOW CREATE TABLE mcp_oauth_bindings")
    ddl = cur.fetchone()["Create Table"]
    ddl = re.sub(r",\n  CONSTRAINT [^\n]+ FOREIGN KEY [^\n,]+", "", ddl)
    ddl = re.sub(r"CONSTRAINT `[^`]+` CHECK", "CONSTRAINT `test_mcp_restriction` CHECK", ddl)
    cur.execute(ddl.replace("CREATE TABLE", "CREATE TEMPORARY TABLE", 1))
