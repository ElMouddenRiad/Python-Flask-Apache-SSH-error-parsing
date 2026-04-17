import mysql.connector as mysql  # pyright: ignore[reportMissingImports]
import os
import logging
from model import ErrorLog

logger = logging.getLogger(__name__)

class ErrorLogDAO:
    def __init__(self):
        self.connection = None

    @staticmethod
    def connect():
        return mysql.connect(
            host=os.getenv("DB_HOST", "localhost"),
            user=os.getenv("DB_USER", "root"),
            password=os.getenv("DB_PASSWORD", ""),
            database=os.getenv("DB_NAME", "log_analysis_db")
        )

    def insert_error_log(self, error_log,connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                sql = """
                    INSERT INTO error_logs (
                        date, level, client_ip, message, pid, full_message
                    ) VALUES (%s, %s, %s, %s, %s, %s)
                """
                values = (error_log.date, error_log.level, error_log.client_ip, error_log.message, error_log.pid, error_log.full_message)
                cursor.execute(sql, values)
                self.connection.commit()
        except mysql.Error as err:
            logger.exception("Erreur lors de l'insertion d'un log d'erreur : %s", err)

    def get_error_logs(self, connection):
        try:
            self.connection = connection
            with self.connection.cursor(dictionary=True) as cursor:
                cursor.execute("SELECT * FROM error_logs")
                result = cursor.fetchall()
                return result
        except mysql.Error as err:
            logger.exception("Erreur lors de la récupération des logs d'erreur : %s", err)
            return []

    def get_error_logs_by_levels(self, connection):
        try:
            self.connection = connection
            with self.connection.cursor(dictionary=True) as cursor:
                cursor.execute("""
                    SELECT level, COUNT(*) AS count
                    FROM error_logs
                    GROUP BY level
                """)
                result = cursor.fetchall()
                return result
        except mysql.Error as err:
            logger.exception("Erreur lors de la récupération des logs d'erreur par niveau : %s", err)
            return []
    def get_unique_pids_by_level(self, connection):
        try:
            self.connection = connection
            with self.connection.cursor(dictionary=True) as cursor:
                cursor.execute("""
                    SELECT level, COUNT(DISTINCT pid) AS unique_pids
                    FROM error_logs
                    GROUP BY level
                """)
                result = cursor.fetchall()
                return result
        except mysql.Error as err:
            logger.exception("Erreur lors de la récupération des PIDs uniques par niveau : %s", err)
            return []

    def get_sum_of_pids(self, connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                cursor.execute("SELECT COUNT(DISTINCT pid) FROM error_logs")
                result = cursor.fetchone()
                return result[0] if result else 0
        except mysql.Error as err:
            logger.exception("Erreur lors de la récupération du nombre de PIDs distincts : %s", err)
            return 0

    def get_sum_of_errors(self, connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) FROM error_logs")
                result = cursor.fetchone()
                return result[0] if result else 0
        except mysql.Error as err:
            logger.exception("Erreur lors de la récupération du nombre total d'erreurs : %s", err)
            return 0