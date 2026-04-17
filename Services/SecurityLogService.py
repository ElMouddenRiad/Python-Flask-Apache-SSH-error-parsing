from DAO.SecurityLogDao import SecurityLogDAO
from collections import defaultdict

class SecurityLogService:
    def __init__(self, connection):
        self.security_log_dao = SecurityLogDAO()
        self.connection = connection

    def get_failed_attempts_by_ip(self, connection):
        return self.security_log_dao.get_failed_attempts_by_ip(connection)

    def get_failed_attempts_by_country(self, connection):
        failed_attempts_by_ip = self.get_failed_attempts_by_ip(connection)
        ips = [ip for ip, _ in failed_attempts_by_ip]
        countries = self.security_log_dao.get_country_by_ip(ips, connection)
        failed_attempts_by_country = defaultdict(int)
        for ip, attempts in failed_attempts_by_ip:
            country = countries.get(ip, 'Unknown')
            failed_attempts_by_country[country] += attempts
        return failed_attempts_by_country

    def get_total_failed_attempts(self, connection):
        return self.security_log_dao.get_total_failed_attempts(connection)


    def get_failed_attempts_by_period(self, connection):
        return self.security_log_dao.get_failed_attempts_by_period(connection)

    def get_failed_attempts_trend(self, connection):
        return self.security_log_dao.get_failed_attempts_trend(connection)

    def get_max_attempts_exceeded(self, connection):
        return self.security_log_dao.get_max_attempts_exceeded(connection)