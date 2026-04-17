import mysql.connector as mysql  # pyright: ignore[reportMissingImports]
from model import WebLog, SecurityLog, GeoIP, UserAgent, ErrorLog
from datetime import datetime
import re
import os
import logging
from user_agents import parse
from geoip2 import database
from DAO.WebLogDao import WebLogDAO
from DAO.UserAgentDao import UserAgentDAO
from DAO.SecurityLogDao import SecurityLogDAO
from DAO.ErrorLogDao import ErrorLogDAO
from DAO.GeoIPDao import GeoIPDAO


class DataBase:
    def __init__(self):
        self.connection = None
        try:
            db_name = os.getenv("DB_NAME", "log_analysis_db")
            if not re.match(r"^[A-Za-z0-9_]+$", db_name):
                raise ValueError("Invalid DB_NAME. Use only letters, numbers and underscores.")

            self.connection = mysql.connect(
                host=os.getenv("DB_HOST", "localhost"),
                user=os.getenv("DB_USER", "root"),
                password=os.getenv("DB_PASSWORD", "")
            )
            cursor = self.connection.cursor()
            cursor.execute(f"CREATE DATABASE IF NOT EXISTS {db_name}")
            cursor.execute(f"USE {db_name}")
        except mysql.Error as err:
            logging.exception("Erreur lors de la connexion à la base de données : %s", err)
        except ValueError as err:
            logging.exception("Erreur de configuration : %s", err)

    def create_tables(self):
        if self.connection is None:
            logging.error("Impossible de creer les tables: connexion DB indisponible.")
            return

        try:
            with self.connection.cursor() as cursor:
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS web_logs (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        client_ip VARCHAR(45),
                        date DATETIME,
                        method VARCHAR(300),
                        url TEXT,
                        status_code INT,
                        bytes_sent INT,
                        referrer TEXT,
                        user_agent TEXT
                    )
                """)

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS security_logs (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        date DATETIME,
                        event VARCHAR(255),
                        client_ip VARCHAR(45),
                        port INT
                    )
                """)

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS geo_ip (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        ip_address VARCHAR(45),
                        country VARCHAR(100),
                        city VARCHAR(100),
                        latitude FLOAT,
                        longitude FLOAT
                    )
                """)

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS user_agents (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        user_agent_string TEXT,
                        browser VARCHAR(100),
                        os VARCHAR(100)
                    )
                """)

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS error_logs (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        date DATETIME,
                        level VARCHAR(50),
                        message TEXT,
                        client_ip VARCHAR(45),
                        pid INTEGER,
                        full_message TEXT       
                    )
                """)

        except mysql.Error as err:
            logging.exception("Erreur lors de la création des tables : %s", err)
    @staticmethod
    def connect():
        return mysql.connect(
            host=os.getenv("DB_HOST", "localhost"),
            user=os.getenv("DB_USER", "root"),
            password=os.getenv("DB_PASSWORD", ""),
            database=os.getenv("DB_NAME", "log_analysis_db")
        )

    def close_connection(self):
        if self.connection is not None:
            self.connection.close()

class DataETL:
    def __init__(self, file_path, db_connection, base_dir, geo_ip_db_path):
        self.file_path = file_path
        self.db_connection = db_connection
        self.base_dir = base_dir
        self.geo_ip_db_path = geo_ip_db_path
        self.geo_reader = None
        year_match = re.search(r"(\d{4})\d{2}\d{2}$", file_path)
        self.default_security_year = int(year_match.group(1)) if year_match else datetime.utcnow().year

    def _get_geo_reader(self):
        if self.geo_reader is None:
            self.geo_reader = database.Reader(self.geo_ip_db_path)
        return self.geo_reader

    def extract(self):
        try:
            full_path = os.path.join(self.base_dir, self.file_path)
            with open(full_path) as f:
                lines = f.readlines()
            return lines
        except Exception as e:
            logging.exception("Erreur lors de l'extraction du fichier %s: %s", self.file_path, e)
            return None

    def transform(self, lines, log_type):
        transformed_data = []
        if log_type == 'access':
            parsed_logs = [self.parse_access_logs(line) for line in lines]
            parsed_logs = [log for log in parsed_logs if log]
            transformed_data = parsed_logs
        elif log_type == 'security':
            parsed_logs = [self.parse_security_logs(line) for line in lines]
            parsed_logs = [log for log in parsed_logs if log]
            transformed_data = parsed_logs
        elif log_type == 'error':
            parsed_logs = [self.parse_error_logs(line) for line in lines]
            parsed_logs = [log for log in parsed_logs if log]
            transformed_data = parsed_logs
        return transformed_data

    def parse_access_logs(self, line):
        # espaces superflus
        line = ' '.join(line.split())

        # Sauts de lignes
        line = line.replace('\n', '')

        pattern = r'(?P<ip>\S+) - - \[(?P<time>.+?)\] "(?P<method>\S+) (?P<url>.*?)\s?HTTP/\d+\.\d+" (?P<status>\d+) (?P<size>\d+|-) "(?P<referrer>.*?)?" "(?P<agent>.*?)"'
        match = re.match(pattern, line)
        if match:
            bytes_sent_raw = match.group('size')
            bytes_sent = int(bytes_sent_raw) if bytes_sent_raw.isdigit() else 0
            log_data = {
                'client_ip': match.group('ip'),
                'date': datetime.strptime(match.group('time'), '%d/%b/%Y:%H:%M:%S %z'),
                'method': match.group('method'),
                'url': match.group('url'),
                'status_code': int(match.group('status')),
                'bytes_sent': bytes_sent,
                'referrer': match.group('referrer') or '-',
                'user_agent': match.group('agent')
            }
            return log_data
        return None

    def parse_security_logs(self, line):
        pattern = r'(?P<time>\w+ \d+ \d+:\d+:\d+) \S+ sshd\[\d+\]: (?P<event>.+?) from (?P<ip>\S+) port (?P<port>\d+) ssh2'
        match = re.match(pattern, line)
        if match:
            event_date = datetime.strptime(match.group('time'), '%b %d %H:%M:%S').replace(year=self.default_security_year)
            return {
                'date': event_date,
                'event': match.group('event'),
                'client_ip': match.group('ip'),
                'port': int(match.group('port'))
            }
        return None

    def geolocate_ip(self, client_ip):
        try:
            reader = self._get_geo_reader()
            response = reader.city(client_ip)
            geo_info = {
                'country': response.country.name,
                'city': response.city.name,
                'latitude': response.location.latitude,
                'longitude': response.location.longitude
            }
            return geo_info
        except Exception as e:
            logging.exception("Erreur lors de la géolocalisation de l'IP %s: %s", client_ip, e)
            return None

    def close_resources(self):
        if self.geo_reader is not None:
            self.geo_reader.close()
            self.geo_reader = None
        
    def parse_error_logs(self, line):
        pattern = r"""
            ^\[?(?P<date>.*?)\]?                  
            \s*\[(?P<module>.*?):((?P<level>\w+))\]   
            \s*\[pid\s+(?P<pid>\d+)\]             
            (?:\s*\[client\s+(?P<client_ip>.*?)\])?   
            \s+(?P<full_message>.*)\s*$           
        """
        match = re.match(pattern, line, re.VERBOSE)

        if match:
            date_str = match.group('date')
            if date_str:
                try:
                    date = datetime.strptime(date_str, '%a %b %d %H:%M:%S.%f %Y')
                except ValueError:
                    try:
                        date = datetime.strptime(date_str, '%a %b %d %H:%M:%S %Y')
                    except ValueError:
                        date = None
            else:
                date = None

            full_message = match.group('full_message')
            message_parts = full_message.split(': ', 1)
            message = full_message if len(message_parts) == 1 else message_parts[1]

            result = {
                'date': date,
                'level': match.group('level'),
                'message': message,
                'client_ip': match.group('client_ip'),
                'pid': int(match.group('pid')),
                'full_message': full_message
            }
            return {k: v for k, v in result.items() if v is not None}  

        return None
    
    def load_web_logs(self, access_log_data):
        web_log_dao = WebLogDAO()
        user_agent_dao = UserAgentDAO()
        geo_ip_dao = GeoIPDAO()

        for log_entry in access_log_data:
            web_log = WebLog(
                log_entry['client_ip'],
                log_entry['date'],
                log_entry['method'],
                log_entry['url'],
                log_entry['status_code'],
                log_entry['bytes_sent'],
                log_entry['referrer'],
                log_entry['user_agent']
            )
            web_log_dao.insert_web_log(web_log,connection=self.db_connection)

            user_agent_string = log_entry['user_agent']
            user_agent_info = parse(user_agent_string)
            user_agent = UserAgent(
                user_agent_string,
                user_agent_info.browser.family,
                user_agent_info.os.family
            )
            user_agent_dao.insert_user_agent(user_agent,connection=self.db_connection)

            # Géolocaliser l'IP
            geo_info = self.geolocate_ip(log_entry['client_ip'])
            if geo_info:
                geo_ip = GeoIP(
                    log_entry['client_ip'],
                    geo_info['country'],
                    geo_info['city'],
                    geo_info['latitude'],
                    geo_info['longitude']
                )
                geo_ip_dao.insert_geo_ip(geo_ip,connection=self.db_connection)

    def load_security_logs(self, secure_log_data):
        security_log_dao = SecurityLogDAO()
        geo_ip_dao = GeoIPDAO()

        for log_entry in secure_log_data:
            security_log = SecurityLog(
                log_entry['date'],
                log_entry['event'],
                log_entry['client_ip'],
                log_entry['port']
            )
            security_log_dao.insert_security_log(security_log,connection=self.db_connection)

            # Géolocalisation
            geo_info = self.geolocate_ip(log_entry['client_ip'])
            if geo_info:
                geo_ip = GeoIP(
                    log_entry['client_ip'],
                    geo_info['country'],
                    geo_info['city'],
                    geo_info['latitude'],
                    geo_info['longitude']
                )
                geo_ip_dao.insert_geo_ip(geo_ip,connection=self.db_connection)

    def load_geo_ip(self, web_log_data, security_log_data):
        geo_ip_dao = GeoIPDAO()

        ip_addresses = set()
        for log_entry in web_log_data:
            ip_addresses.add(log_entry['client_ip'])
        for log_entry in security_log_data:
            ip_addresses.add(log_entry['client_ip'])

        for ip_address in ip_addresses:
            geo_info = self.geolocate_ip(ip_address)
            if geo_info:
                geo_ip = GeoIP(
                    ip_address,
                    geo_info['country'],
                    geo_info['city'],
                    geo_info['latitude'],
                    geo_info['longitude']
                )
                geo_ip_dao.insert_geo_ip(geo_ip, connection=self.db_connection)

    def load_user_agents(self, web_log_data):
        user_agent_dao = UserAgentDAO()

        for log_entry in web_log_data:
            user_agent_string = log_entry['user_agent']
            user_agent_info = parse(user_agent_string)
            user_agent = UserAgent(
                user_agent_string,
                user_agent_info.browser.family,
                user_agent_info.os.family
            )
            user_agent_dao.insert_user_agent(user_agent, connection=self.db_connection)
    
    def load_error_logs(self, error_log_data):
        error_log_dao = ErrorLogDAO()

        for log_entry in error_log_data:
            client_ip = log_entry.get('client_ip', None)
            pid = log_entry.get('pid', None)
            full_message = log_entry.get('full_message', None)
            error_log = ErrorLog(
                log_entry['date'],
                log_entry['level'],
                log_entry['message'],
                client_ip,
                pid,
                full_message
            )
            error_log_dao.insert_error_log(error_log,connection=self.db_connection)

    def load(self):
        access_log_data = None
        secure_log_data = None

        if self.file_path.endswith('access_log'):
            access_log_lines = self.extract()
            if access_log_lines:
                access_log_data = self.transform(access_log_lines, 'access')
                self.load_web_logs(access_log_data)

        elif self.file_path.endswith('secure-20220313'):
            secure_log_lines = self.extract()
            if secure_log_lines:
                secure_log_data = self.transform(secure_log_lines, 'security')
                self.load_security_logs(secure_log_data)
        elif self.file_path.endswith('error_log'):
            error_log_lines = self.extract()
            if error_log_lines:
                error_log_data = self.transform(error_log_lines, 'error')
                self.load_error_logs(error_log_data)

        if access_log_data and secure_log_data:
            self.load_geo_ip(access_log_data, secure_log_data)


    
# Exemple d'utilisation
if __name__ == '__main__':

    db = DataBase()
    db.create_tables()

    # Repertoires (surchargables par variables d'environnement)
    base_dir = os.getenv("BASE_DIR", os.path.join(os.path.dirname(__file__), "files"))
    geo_ip_db_path = os.getenv("GEOIP_DB_PATH", os.path.join(os.path.dirname(__file__), "GeoLite2-City.mmdb"))


    access_log_etl = DataETL('access_log', db.connection, base_dir, geo_ip_db_path)
    secure_log_etl = DataETL('secure-20220313', db.connection, base_dir, geo_ip_db_path)
    error_log_etl = DataETL('error_log', db.connection, base_dir, geo_ip_db_path)  

    try:
        access_log_etl.load()
        secure_log_etl.load()
        error_log_etl.load()
    finally:
        access_log_etl.close_resources()
        secure_log_etl.close_resources()
        error_log_etl.close_resources()
        db.close_connection()