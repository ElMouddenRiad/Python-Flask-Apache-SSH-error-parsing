# UserAgentDao.py
import mysql.connector as mysql  # pyright: ignore[reportMissingImports]
import os
import logging

logger = logging.getLogger(__name__)

class UserAgentDAO:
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

    def insert_user_agent(self, user_agent,connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                sql = """
                INSERT INTO user_agents (user_agent_string, browser, os)
                VALUES (%s, %s, %s)
                """
                values = (user_agent.user_agent_string, user_agent.browser, user_agent.os)
                cursor.execute(sql, values)
                self.connection.commit()
        except mysql.Error as err:
            logger.exception("Error inserting user agent: %s", err)

    def get_browser_stats(self, connection):
        try:
            with connection.cursor(dictionary=True) as cursor:
                cursor.execute("""
                    SELECT 
                        CASE
                            WHEN user_agent LIKE '%Chrome%' THEN 'Chrome'
                            WHEN user_agent LIKE '%Firefox%' THEN 'Firefox'
                            WHEN user_agent LIKE '%Safari%' THEN 'Safari'
                            WHEN user_agent LIKE '%Edge%' THEN 'Edge'
                            WHEN user_agent LIKE '%MSIE%' OR user_agent LIKE '%Trident%' THEN 'Internet Explorer'
                            ELSE 'Others'
                        END AS browser,
                        COUNT(id) AS hits,
                        COUNT(DISTINCT client_ip) AS visitors
                    FROM web_logs
                    GROUP BY browser
                    ORDER BY hits DESC
                """)
                result = cursor.fetchall()
                return [{'browser': row['browser'], 'hits': row['hits'], 'visitors': row['visitors']} for row in result]
        except mysql.Error as err:
            logger.exception("Error fetching browser stats: %s", err)
            return []

    def get_os_stats(self, connection):
        try:
            with connection.cursor(dictionary=True) as cursor:
                cursor.execute("""
                    SELECT 
                        CASE
                            WHEN user_agent LIKE '%Windows%' THEN 'Windows'
                            WHEN user_agent LIKE '%Mac OS%' THEN 'macOS'
                            WHEN user_agent LIKE '%Linux%' THEN 'Linux'
                            WHEN user_agent LIKE '%Android%' THEN 'Android'
                            WHEN user_agent LIKE '%iPhone%' OR user_agent LIKE '%iPad%' THEN 'iOS'
                            ELSE 'Others'
                        END AS os,
                        COUNT(id) AS hits,
                        COUNT(DISTINCT client_ip) AS visitors
                    FROM web_logs
                    GROUP BY os
                    ORDER BY hits DESC
                """)
                result = cursor.fetchall()
                return [{'os': row['os'], 'hits': row['hits'], 'visitors': row['visitors']} for row in result]
        except mysql.Error as err:
            logger.exception("Error fetching OS stats: %s", err)
            return []