#!/usr/bin/env python3
"""
Database Recreation Script for Magic Auth System

This script DROPS and recreates the database from scratch:
1. Drops the 'magic_auth' database if it exists
2. Creates fresh database
3. Creates all tables in order
4. Creates all stored procedures in order

⚠️  WARNING: This will DELETE ALL DATA in the magic_auth database!

Usage:
    python scripts/recreate_database.py
    
Environment Variables (optional):
    DB_HOST - Database host (default: localhost)
    DB_PORT - Database port (default: 3306)
    DB_USER - Database user (default: root)
    DB_MYSQL_PASSWORD - Database password (default: prompt)
"""

import os
import sys
import getpass
import pymysql
import pymysql.cursors
from pathlib import Path


# Database configuration
DB_CONFIG = {
    'host': os.getenv('DB_HOST', 'localhost'),
    'port': int(os.getenv('DB_PORT', 3306)),
    'user': os.getenv('DB_USER', 'root'),
    'password': os.getenv('DB_MYSQL_PASSWORD'),
    'charset': 'utf8mb4',
    'cursorclass': pymysql.cursors.DictCursor,
    'init_command': "SET SESSION time_zone='+00:00'",
    'autocommit': False
}

# Base directory
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
from scripts.bootstrap_root_user import read_root_password, bootstrap_root_user
SCHEMAS_DIR = BASE_DIR / 'schemas'

# Files to execute in order
TABLE_FILES = [
    'tables/01_create_database.sql',
    'tables/02_create_tables.sql',
    'tables/03_create_indexes.sql',
    'tables/04_add_constraints.sql',
    'tables/05_initialize_data.sql',
    'tables/09_email_activation_tables.sql',  # schemas/tables/09_email_activation_tables.sql
    'tables/06_create_views.sql',
    'tables/07_error_logs.sql',
    'tables/08_activity_logging_tables.sql',
    'tables/10_external_accounts.sql',  # schemas/tables/10_external_accounts.sql
    'tables/11_patreon_entitlements.sql',  # schemas/tables/11_patreon_entitlements.sql
]
# Legacy plaintext password-reset schema is intentionally absent from fresh
# destructive bootstrap; reset links live in hash-only email activation tables.

STORED_PROCEDURE_FILES = [
    'stored_procedures/01_user_management.sql',
    'stored_procedures/02_user_groups.sql',
    'stored_procedures/03_projects.sql',
    'stored_procedures/04_project_groups.sql',
    'stored_procedures/05_global_roles.sql',
    'stored_procedures/06_permission_assignments.sql',
    'stored_procedures/07_sessions_analytics.sql',
    'stored_procedures/08_admin_operations.sql',
    'stored_procedures/09_system_maintenance.sql',
    'stored_procedures/10_error_logging.sql',
    'stored_procedures/11_activity_logging.sql',
    'stored_procedures/12_activity_context.sql',
    'stored_procedures/13_api_keys.sql',
    'stored_procedures/14_email_activation.sql',  # schemas/stored_procedures/14_email_activation.sql
    'stored_procedures/15_external_accounts.sql',  # schemas/stored_procedures/15_external_accounts.sql
    'stored_procedures/16_patreon_entitlements.sql',  # schemas/stored_procedures/16_patreon_entitlements.sql
]

TRIGGER_FILES = [
    'triggers/01_activity_logging_triggers.sql',
    'triggers/02_permission_activity_triggers.sql',
    'triggers/03_api_key_activity_triggers.sql',
    'triggers/04_email_activation_triggers.sql',  # schemas/triggers/04_email_activation_triggers.sql
    'triggers/05_external_accounts_triggers.sql',  # schemas/triggers/05_external_accounts_triggers.sql
    'triggers/06_patreon_entitlements_triggers.sql',  # schemas/triggers/06_patreon_entitlements_triggers.sql
    'triggers/09_group_scope_triggers.sql',  # graph writers serialize until commit
]

BILLING_PROVIDER_FACT_FILES = [
    'tables/12_billing_provider_facts.sql',  # schemas/tables/12_billing_provider_facts.sql (incl. billing_groups, mapping, catalog, re-keyed facts, v_user_billing_group_access)
    'stored_procedures/17_billing_provider_facts.sql',  # schemas/stored_procedures/17_billing_provider_facts.sql
    'stored_procedures/18_billing_groups.sql',  # schemas/stored_procedures/18_billing_groups.sql (group/catalog/resolver procs)
    'triggers/07_billing_provider_facts_triggers.sql',  # schemas/triggers/07_billing_provider_facts_triggers.sql
]

# Provider-agnostic OAuth configuration. Runs last: the catalog table
# is referenced at run time by the external-account triggers and procedures above.
OAUTH_CONNECTION_FILES = [
    'tables/13_oauth_connections.sql',  # schemas/tables/13_oauth_connections.sql
    'tables/14_assistant.sql',  # root-only assistant and LangGraph persistence
    'tables/16_mcp_oauth.sql',
    'stored_procedures/19_oauth_connections.sql',  # schemas/stored_procedures/19_oauth_connections.sql
    'triggers/08_oauth_connections_triggers.sql',  # schemas/triggers/08_oauth_connections_triggers.sql
]


def print_header(text):
    """Print a formatted header"""
    print("\n" + "=" * 80)
    print(f"  {text}")
    print("=" * 80)


def print_step(step_num, total_steps, text):
    """Print a formatted step"""
    print(f"\n[{step_num}/{total_steps}] {text}")


def print_warning():
    """Print warning message"""
    print("\n" + "!" * 80)
    print("  ⚠️  WARNING: This will DELETE ALL DATA in the 'magic_auth' database!")
    print("!" * 80)


def confirm_action():
    """Ask user to confirm the destructive action"""
    print("\n  Type 'YES' to confirm database recreation: ", end="")
    confirmation = input().strip()
    return confirmation == 'YES'


def execute_sql_file(connection, file_path):
    """
    Execute a SQL file with proper handling of delimiters and multiple statements
    
    Args:
        connection: PyMySQL connection object
        file_path: Path to SQL file
    """
    print(f"    Executing: {file_path.name}...", end=" ")
    
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            sql_content = f.read()
        
        # Split by delimiter changes and execute
        cursor = connection.cursor()
        current_delimiter = ';'
        statements = []
        current_statement = []
        
        for line in sql_content.split('\n'):
            line_stripped = line.strip()
            
            # Check for delimiter change
            if line_stripped.upper().startswith('DELIMITER'):
                if current_statement:
                    stmt = '\n'.join(current_statement).strip()
                    if stmt and not stmt.startswith('--'):
                        statements.append((stmt, current_delimiter))
                    current_statement = []
                
                # Extract new delimiter
                parts = line_stripped.split()
                if len(parts) > 1:
                    current_delimiter = parts[1]
                continue
            
            # Skip empty lines and comments
            if not line_stripped or line_stripped.startswith('--'):
                continue
            
            current_statement.append(line)
            
            # Check if statement ends with current delimiter
            if line_stripped.endswith(current_delimiter):
                stmt = '\n'.join(current_statement).strip()
                # Remove the delimiter from the end
                if current_delimiter != ';':
                    stmt = stmt[:-len(current_delimiter)].strip()
                else:
                    stmt = stmt[:-1].strip()
                
                if stmt and not stmt.startswith('--'):
                    statements.append((stmt, current_delimiter))
                current_statement = []
        
        # Add any remaining statement
        if current_statement:
            stmt = '\n'.join(current_statement).strip()
            if stmt and not stmt.startswith('--'):
                statements.append((stmt, current_delimiter))
        
        # Execute all statements
        for stmt, delim in statements:
            if stmt:
                try:
                    cursor.execute(stmt)
                except Exception as e:
                    # Ignore "database exists" and "table exists" errors
                    if 'already exists' not in str(e).lower():
                        raise
        
        connection.commit()
        cursor.close()
        print("✓ Done")
        return True
        
    except Exception as e:
        print(f"✗ Failed")
        print(f"    Error: {str(e)}")
        connection.rollback()
        return False


def drop_database(connection):
    """Drop the magic_auth database"""
    print("\n  Dropping existing 'magic_auth' database...", end=" ")
    try:
        cursor = connection.cursor()
        cursor.execute("DROP DATABASE IF EXISTS magic_auth")
        connection.commit()
        cursor.close()
        print("✓ Done")
        return True
    except Exception as e:
        print(f"✗ Failed")
        print(f"    Error: {str(e)}")
        return False


def recreate_database():
    """Main function to recreate the database"""
    print_header("Magic Auth Database Recreation Script")
    print_warning()
    
    # Ask for confirmation
    if not confirm_action():
        print("\n✗ Database recreation cancelled by user.")
        sys.exit(0)
    
    # Get password if not provided
    if not DB_CONFIG['password']:
        DB_CONFIG['password'] = getpass.getpass(f"\nEnter password for {DB_CONFIG['user']}@{DB_CONFIG['host']}: ")
    
    print(f"\nConnecting to MySQL at {DB_CONFIG['host']}:{DB_CONFIG['port']}...")
    
    root_password = read_root_password()

    try:
        # Connect without specifying database
        connection = pymysql.connect(**DB_CONFIG)
        print("✓ Connected successfully")
        
        # Drop existing database
        print_header("Dropping Existing Database")
        if not drop_database(connection):
            print("\n✗ Failed to drop database. Aborting.")
            sys.exit(1)
        
        # Calculate total steps
        total_steps = len(TABLE_FILES) + len(STORED_PROCEDURE_FILES) + len(TRIGGER_FILES) + len(BILLING_PROVIDER_FACT_FILES) + len(OAUTH_CONNECTION_FILES)
        current_step = 0
        
        # Execute table files
        print_header("Creating Tables and Initial Data")
        for file_name in TABLE_FILES:
            current_step += 1
            file_path = SCHEMAS_DIR / file_name
            
            if not file_path.exists():
                print(f"✗ File not found: {file_path}")
                sys.exit(1)
            
            print_step(current_step, total_steps, f"Processing {file_name}")
            if not execute_sql_file(connection, file_path):
                print("\n✗ Failed to execute table file. Aborting.")
                sys.exit(1)
        
        # Execute stored procedure files
        print_header("Creating Stored Procedures")
        for file_name in STORED_PROCEDURE_FILES:
            current_step += 1
            file_path = SCHEMAS_DIR / file_name
            
            if not file_path.exists():
                print(f"✗ File not found: {file_path}")
                sys.exit(1)
            
            print_step(current_step, total_steps, f"Processing {file_name}")
            if not execute_sql_file(connection, file_path):
                print("\n✗ Failed to execute stored procedure file. Aborting.")
                sys.exit(1)
        
        # Execute trigger files
        print_header("Creating Activity Logging Triggers")
        for file_name in TRIGGER_FILES:
            current_step += 1
            file_path = SCHEMAS_DIR / file_name
            
            if not file_path.exists():
                print(f"✗ File not found: {file_path}")
                sys.exit(1)
            
            print_step(current_step, total_steps, f"Processing {file_name}")
            if not execute_sql_file(connection, file_path):
                print("\n✗ Failed to execute trigger file. Aborting.")
                sys.exit(1)

        # Execute additive billing provider-fact files after existing Patreon artifacts
        print_header("Creating Billing Provider Fact Artifacts")
        for file_name in BILLING_PROVIDER_FACT_FILES:
            current_step += 1
            file_path = SCHEMAS_DIR / file_name

            if not file_path.exists():
                print(f"✗ File not found: {file_path}")
                sys.exit(1)

            print_step(current_step, total_steps, f"Processing {file_name}")
            if not execute_sql_file(connection, file_path):
                print("\n✗ Failed to execute billing provider fact file. Aborting.")
                sys.exit(1)
        
        # Execute provider-agnostic OAuth configuration files last
        print_header("Creating OAuth Connection Artifacts")
        for file_name in OAUTH_CONNECTION_FILES:
            current_step += 1
            file_path = SCHEMAS_DIR / file_name

            if not file_path.exists():
                print(f"✗ File not found: {file_path}")
                sys.exit(1)

            print_step(current_step, total_steps, f"Processing {file_name}")
            if not execute_sql_file(connection, file_path):
                print("\n✗ Failed to execute OAuth connection file. Aborting.")
                sys.exit(1)
        
        # Verify database creation
        print_header("Verification")
        cursor = connection.cursor()
        
        # Check tables
        cursor.execute("""
            SELECT COUNT(*) as count 
            FROM information_schema.tables 
            WHERE table_schema = 'magic_auth' AND table_type = 'BASE TABLE'
        """)
        table_count = cursor.fetchone()['count']
        print(f"  Tables created: {table_count}")
        
        # Check stored procedures
        cursor.execute("""
            SELECT COUNT(*) as count 
            FROM information_schema.routines 
            WHERE routine_schema = 'magic_auth' AND routine_type = 'PROCEDURE'
        """)
        sp_count = cursor.fetchone()['count']
        print(f"  Stored procedures created: {sp_count}")
        
        # Check views
        cursor.execute("""
            SELECT COUNT(*) as count 
            FROM information_schema.views 
            WHERE table_schema = 'magic_auth'
        """)
        view_count = cursor.fetchone()['count']
        print(f"  Views created: {view_count}")
        
        # Check triggers
        cursor.execute("""
            SELECT COUNT(*) as count 
            FROM information_schema.triggers 
            WHERE trigger_schema = 'magic_auth'
        """)
        trigger_count = cursor.fetchone()['count']
        print(f"  Triggers created: {trigger_count}")
        
        cursor.close()
        bootstrap_root_user(connection, password=root_password)
        connection.close()
        
        print_header("Database Recreation Complete!")
        print("\n✓ Database 'magic_auth' has been recreated successfully!")
        print("Root account provisioned with the password supplied during setup.")
        
    except pymysql.Error as e:
        print(f"\n✗ Database error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n✗ Unexpected error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    recreate_database()
