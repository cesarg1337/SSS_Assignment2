"""load_database: Functionality for loading the PostGreSQL database.
Date of last change: 5/12.
Part of SSS Assignment 2."""

# For environment variables (.env like Jafar!)
import os

# Interaction with PostGreSQL database
import psycopg

# For the environment variables
from dotenv import load_dotenv

# Use rows
from psycopg.rows import dict_row


# Actually load the environment variables
load_dotenv()

def connection():
    """connection: Returns connection object (cursor) for interacting 
    with the database."""
    # Setup connection: previously it was hardcoded. Bad practice :)
    conn = psycopg.connect(
        host=os.environ["DB_HOST"],
        port=int(os.environ["DB_PORT"]),
        dbname=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        row_factory=dict_row
    )

    return conn





