import mysql.connector as mysql  # pyright: ignore[reportMissingImports]
import os
import logging

logger = logging.getLogger(__name__)

class WebLogDAO:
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

    def insert_web_log(self, web_log,connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                sql = """
                INSERT INTO web_logs (client_ip, date, method, url, status_code, bytes_sent, referrer, user_agent)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """
                values = (web_log.client_ip, web_log.date, web_log.method, web_log.url, web_log.status_code, web_log.bytes_sent, web_log.referrer, web_log.user_agent)
                cursor.execute(sql, values)
                self.connection.commit()
        except mysql.Error as err:
            logger.exception("Error inserting web log: %s", err)

    def get_total_requests(self, connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) FROM web_logs")
                result = cursor.fetchone()
                return result[0] if result else 0
        except mysql.Error as err:
            logger.exception("Erreur lors de la récupération du nombre total de requêtes : %s", err)
            return 0

    def get_total_unique_visitors(self, connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                cursor.execute("SELECT COUNT(DISTINCT client_ip) FROM web_logs")
                result = cursor.fetchone()
                return result[0] if result else 0
        except mysql.Error as err:
            logger.exception("Error fetching total unique visitors: %s", err)
            return 0

    def get_not_found_requests(self, connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) FROM web_logs WHERE status_code = 404")
                result = cursor.fetchone()
                return result[0] if result else 0
        except mysql.Error as err:
            logger.exception("Erreur lors de la récupération des requêtes non trouvées : %s", err)
            return 0

    def get_requested_files(self, connection):
        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT url, COUNT(*) AS hits, COUNT(DISTINCT client_ip) AS visitors
                    FROM web_logs
                    GROUP BY url
                    ORDER BY hits DESC
                    LIMIT 20
                """)
                result = cursor.fetchall()
                return [{'name': row[0], 'hits': row[1], 'visitors': row[2]} for row in result]
        except mysql.Error as err:
            logger.exception("Error fetching requested files: %s", err)
            return []

        
    def get_unique_visitors_per_day(self, connection):
        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT DATE(date) AS day, COUNT(DISTINCT client_ip) AS visitors
                    FROM web_logs
                    GROUP BY day
                    ORDER BY day
                """)
                result = cursor.fetchall()
                return result if result else []
        except mysql.Error as err:
            logger.exception("Error fetching unique visitors per day: %s", err)
            return []
    
    def get_visitors(self, connection, group_by_field):
        allowed_fields = {"client_ip", "method", "status_code", "referrer", "url"}
        if group_by_field not in allowed_fields:
            return []

        try:
            with connection.cursor(dictionary=True) as cursor:
                cursor.execute(f"""
                    SELECT {group_by_field} AS name, COUNT(DISTINCT client_ip) AS visitors
                    FROM web_logs
                    GROUP BY {group_by_field}
                    ORDER BY visitors DESC
                    LIMIT 20
                """)
                result = cursor.fetchall()
                return [{'name': row['name'], 'visitors': row['visitors']} for row in result]
        except mysql.Error as err:
            logger.exception("Error fetching visitors: %s", err)
            return []
        

    def get_hits_per_day(self, connection):
        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT DATE(date) AS day, COUNT(*) AS hits
                    FROM web_logs
                    GROUP BY day
                    ORDER BY day
                """)
                result = cursor.fetchall()
                return result if result else []
        except mysql.Error as err:
            logger.exception("Error fetching hits per day: %s", err)
            return []
        
    def get_static_requests(self, connection):
        try:
            with connection.cursor(dictionary=True) as cursor:
                cursor.execute("""
                    SELECT url AS name, COUNT(*) AS hits 
                    FROM web_logs 
                    WHERE url LIKE '%.css' OR url LIKE '%.js' OR url LIKE '%.png' OR url LIKE '%.jpg' OR url LIKE '%.gif'
                    GROUP BY url 
                    ORDER BY hits DESC
                    LIMIT 20
                """)
                result = cursor.fetchall()
                return result if result else []
        except mysql.Error as err:
            logger.exception("Error fetching static requests: %s", err)
            return []

    def get_visitor_hostnames_and_ips(self, connection):
        try:
            with connection.cursor(dictionary=True) as cursor:
                cursor.execute("""
                    SELECT client_ip AS name, COUNT(*) AS hits 
                    FROM web_logs 
                    GROUP BY client_ip 
                    ORDER BY hits DESC
                    LIMIT 20
                """)
                result = cursor.fetchall()
                return result if result else []
        except mysql.Error as err:
            logger.exception("Error fetching visitor hostnames and IPs: %s", err)
            return []

    def get_referrer_urls(self, connection):
        try:
            with connection.cursor(dictionary=True) as cursor:
                cursor.execute("""
                    SELECT referrer AS name, COUNT(*) AS hits 
                    FROM web_logs 
                    WHERE referrer IS NOT NULL AND referrer <> '-'
                    GROUP BY referrer 
                    ORDER BY hits DESC
                    LIMIT 20
                """)
                result = cursor.fetchall()
                return result if result else []
        except mysql.Error as err:
            logger.exception("Error fetching referrer URLs: %s", err)
            return []
    def get_time_distribution(self, connection):
        try:
            self.connection = connection
            with self.connection.cursor(dictionary=True) as cursor:
                cursor.execute("""
                    SELECT HOUR(date) AS hour, COUNT(*) AS hits, COUNT(DISTINCT client_ip) AS visitors
                    FROM web_logs
                    GROUP BY HOUR(date)
                    ORDER BY hour
                """)
                result = cursor.fetchall()
                return result
        except mysql.Error as err:
            logger.exception("Error fetching time distribution: %s", err)
            return []