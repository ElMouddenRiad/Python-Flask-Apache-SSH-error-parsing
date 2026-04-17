import mysql.connector as mysql  # pyright: ignore[reportMissingImports]
import os
import logging
from model import GeoIP

logger = logging.getLogger(__name__)

class GeoIPDAO:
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

    def insert_geo_ip(self, geo_ip, connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                sql = """
                    INSERT INTO geo_ip (
                        ip_address, country, city, latitude, longitude
                    ) VALUES (%s, %s, %s, %s, %s)
                """
                values = (geo_ip.ip_address, geo_ip.country, geo_ip.city, geo_ip.latitude, geo_ip.longitude)
                cursor.execute(sql, values)
                self.connection.commit()
        except mysql.Error as err:
            logger.exception("Erreur lors de l'insertion d'une entrée de géolocalisation : %s", err)

    def get_geo_ip_by_ip(self, ip_address, connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                cursor.execute("SELECT * FROM geo_ip WHERE ip_address = %s", (ip_address,))
                result = cursor.fetchone()
                if not result:
                    return None
                return GeoIP(
                    ip_address=result[1],
                    country=result[2],
                    city=result[3],
                    latitude=result[4],
                    longitude=result[5],
                    id=result[0],
                )
        except mysql.connector.Error as err:
            logger.exception("Erreur lors de la récupération des informations de géolocalisation pour l'IP %s : %s", ip_address, err)
            return None

    def get_all_geo_ip(self, connection, limit=100):
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT * FROM geo_ip LIMIT %s", (limit,))
                result = cursor.fetchall()
                return [
                    GeoIP(
                        ip_address=row[1],
                        country=row[2],
                        city=row[3],
                        latitude=row[4],
                        longitude=row[5],
                        id=row[0],
                    )
                    for row in result
                ]
        except mysql.connector.Error as err:
            logger.exception("Erreur lors de la récupération de toutes les entrées de géolocalisation : %s", err)
            return []
        
    def get_ip_count_by_country(self, connection):
        try:
            self.connection = connection
            with self.connection.cursor() as cursor:
                cursor.execute("""
                    SELECT country, COUNT(*) AS count
                    FROM geo_ip
                    GROUP BY country
                    ORDER BY count DESC
                """)
                result = cursor.fetchall()
                return [{'country': row[0], 'count': row[1]} for row in result]
        except mysql.Error as err:
            logger.exception("Erreur lors de la récupération du nombre d'IP par pays : %s", err)
            return []
