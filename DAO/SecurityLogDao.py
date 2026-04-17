import mysql.connector as mysql  # pyright: ignore[reportMissingImports]
import os
import logging
from model import SecurityLog

logger = logging.getLogger(__name__)

class SecurityLogDAO:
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

    def insert_security_log(self, security_log, connection):
        try:
            with connection.cursor() as cursor:
                sql = """
                    INSERT INTO security_logs (
                        date, event, client_ip, port
                    ) VALUES (%s, %s, %s, %s)
                """
                values = (security_log.date, security_log.event, security_log.client_ip, security_log.port)
                cursor.execute(sql, values)
                connection.commit()
        except mysql.Error as err:
            logger.exception("Error inserting security log: %s", err)

    def get_failed_attempts_by_ip(self, connection):
        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT client_ip, COUNT(*) AS attempts
                    FROM security_logs
                    WHERE event LIKE '%Failed%'
                    GROUP BY client_ip
                    ORDER BY attempts DESC
                    LIMIT 20
                """)
                result = cursor.fetchall()
                return result
        except mysql.Error as err:
            logger.exception("Error fetching failed attempts by IP: %s", err)
            return []

    def get_country_by_ip(self, ips, connection):
        if not ips:
            return {}

        try:
            with connection.cursor() as cursor:
                format_strings = ','.join(['%s'] * len(ips))
                cursor.execute(f"""
                    SELECT ip_address, country
                    FROM geo_ip
                    WHERE ip_address IN ({format_strings})
                """, tuple(ips))
                result = cursor.fetchall()
                return {row[0]: row[1] for row in result}
        except mysql.Error as err:
            logger.exception("Error fetching country by IP: %s", err)
            return {}

    def get_all_security_logs(self, connection):
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT * FROM security_logs")
                result = cursor.fetchall()
                return result
        except mysql.Error as err:
            logger.exception("Error fetching all security logs: %s", err)
            return []
    
    def get_total_failed_attempts(self, connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                cursor.execute("""
                    SELECT COUNT(*)
                    FROM security_logs
                    WHERE event LIKE '%Failed%'
                """)
                result = cursor.fetchone()
                return result[0] if result else 0
        except mysql.Error as err:
            logger.exception("Error fetching total failed attempts: %s", err)
            return 0


    def get_failed_attempts_by_period(self, connection):
        try:
            with connection.cursor(dictionary=True) as cursor:
                cursor.execute("""
                    SELECT DATE(date) as period, COUNT(*) as attempts
                    FROM security_logs
                    WHERE event LIKE '%Failed%'
                    GROUP BY period
                """)
                return cursor.fetchall()
        except mysql.Error as err:
            logger.exception("Error fetching failed attempts by period: %s", err)
            return []

    def get_failed_attempts_trend(self, connection):
        try:
            with connection.cursor(dictionary=True) as cursor:
                cursor.execute("""
                    SELECT
                        DATE_FORMAT(date, '%Y-%u') as week,
                        COUNT(*) as attempts
                    FROM security_logs
                    WHERE event LIKE '%Failed%'
                    GROUP BY week
                    ORDER BY week
                """)
                weekly_data = cursor.fetchall()

                cursor.execute("""
                    SELECT
                        DATE_FORMAT(date, '%Y-%m') as month,
                        COUNT(*) as attempts
                    FROM security_logs
                    WHERE event LIKE '%Failed%'
                    GROUP BY month
                    ORDER BY month
                """)
                monthly_data = cursor.fetchall()

                return {
                    'weekly': weekly_data,
                    'monthly': monthly_data
                }
        except mysql.Error as err:
            logger.exception("Error fetching failed attempts trend: %s", err)
            return {'weekly': [], 'monthly': []}

    def get_max_attempts_exceeded(self, connection):
        try:
            with connection.cursor(dictionary=True) as cursor:
                cursor.execute("""
                    SELECT client_ip, COUNT(*) as attempts
                    FROM security_logs
                    WHERE event LIKE '%maximum authentication attempts exceeded%'
                    GROUP BY client_ip
                """)
                return cursor.fetchall()
        except mysql.Error as err:
            logger.exception("Error fetching max attempts exceeded: %s", err)
            return []
    