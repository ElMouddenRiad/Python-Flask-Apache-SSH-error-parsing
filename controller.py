from flask import Flask, render_template
from Services.WebLogService import WebLogService
from Services.UserAgentService import UserAgentService
from Services.SecurityLogService import SecurityLogService
from Services.ErrorLogService import ErrorLogService
from Services.GeoIPService import GeoIPService
import mysql.connector as mysql  # pyright: ignore[reportMissingImports]
import os
import logging

app = Flask(__name__)
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class Controller:
    def __init__(self):
        self.connection = None
        self.web_log_service = None
        self.user_agent_service = None
        self.security_log_service = None
        self.error_log_service = None
        self.geo_ip_service = None

        try:
            self.connection = mysql.connect(
                host=os.getenv("DB_HOST", "localhost"),
                user=os.getenv("DB_USER", "root"),
                password=os.getenv("DB_PASSWORD", ""),
                database=os.getenv("DB_NAME", "log_analysis_db")
            )
            self.web_log_service = WebLogService(self.connection)
            self.user_agent_service = UserAgentService(self.connection)
            self.security_log_service = SecurityLogService(self.connection)
            self.error_log_service = ErrorLogService(self.connection)
            self.geo_ip_service = GeoIPService(self.connection)
        except mysql.Error as err:
            logger.exception("Database initialization failed: %s", err)

    @property
    def is_ready(self):
        return self.connection is not None

controller = Controller()

@app.route('/')
def index():
    return render_template('index.html')


def render_unavailable(error_message="Service indisponible. Verifiez la connexion a la base de donnees."):
    return render_template('error.html', error=error_message), 503

@app.route('/web')
def web_dashboard():
    if not controller.is_ready:
        return render_unavailable()

    try:
        web_dashboard_data = controller.web_log_service.get_web_dashboard_data(controller.connection)
        time_distribution = controller.web_log_service.get_time_distribution()

        return render_template('web_dashboard.html',
                               unique_visitors_per_day=web_dashboard_data['unique_visitors_per_day'],
                               requested_files=web_dashboard_data['requested_files'],
                               static_requests=web_dashboard_data['static_requests'],
                               visitor_hostnames_and_ips=web_dashboard_data['visitor_hostnames_and_ips'],
                               referrer_urls=web_dashboard_data['referrer_urls'],
                               totals=web_dashboard_data['totals'],
                               time_distribution=time_distribution)
    except Exception as e:
        logger.exception("Web dashboard error: %s", e)
        return render_template('web_dashboard.html',
                               unique_visitors_per_day=[],
                               requested_files=[],
                               static_requests=[],
                               visitor_hostnames_and_ips=[],
                               referrer_urls=[],
                               totals={},
                               time_distribution=[])

@app.route('/user-agent')
def user_agent_dashboard():
    if not controller.is_ready:
        return render_unavailable()

    try:
        user_agent_stats = controller.user_agent_service.get_user_agent_stats(controller.connection)
        return render_template('userAgent_dashboard.html', user_agent_stats=user_agent_stats)
    except Exception as e:
        logger.exception("User-agent dashboard error: %s", e)
        return render_template('userAgent_dashboard.html', user_agent_stats={'browser_stats': [], 'os_stats': []})


@app.route('/security')
def security_dashboard():
    if not controller.is_ready:
        return render_unavailable()

    try:
        failed_attempts_by_ip = controller.security_log_service.get_failed_attempts_by_ip(controller.connection)
        failed_attempts_by_country = controller.security_log_service.get_failed_attempts_by_country(controller.connection)
        total_failed_attempts = controller.security_log_service.get_total_failed_attempts(controller.connection)
        failed_attempts_by_period = controller.security_log_service.get_failed_attempts_by_period(controller.connection)
        failed_attempts_trend = controller.security_log_service.get_failed_attempts_trend(controller.connection)
        max_attempts_exceeded = controller.security_log_service.get_max_attempts_exceeded(controller.connection)

        return render_template('security_dashboard.html', 
                               failed_attempts_by_ip=failed_attempts_by_ip,
                               failed_attempts_by_country=failed_attempts_by_country,
                               total_failed_attempts=total_failed_attempts,
                               failed_attempts_by_period=failed_attempts_by_period,
                               failed_attempts_trend=failed_attempts_trend,
                               max_attempts_exceeded=max_attempts_exceeded)
    except Exception as e:
        logger.exception("Security dashboard error: %s", e)
        return render_template('security_dashboard.html',
                               failed_attempts_by_ip=[],
                               failed_attempts_by_country={},
                               total_failed_attempts=0,
                               failed_attempts_by_period=[],
                               failed_attempts_trend={'weekly': [], 'monthly': []},
                               max_attempts_exceeded=[])

@app.route('/geoip')
def geoip_dashboard():
    if not controller.is_ready:
        return render_unavailable()

    try:
        all_geo_ip = controller.geo_ip_service.get_all_geo_ip(limit=1000)
        ip_count_by_country = controller.geo_ip_service.get_ip_count_by_country()
        return render_template('geoip_dashboard.html', all_geo_ip=all_geo_ip, ip_count_by_country=ip_count_by_country)
    except Exception as e:
        logger.exception("GeoIP dashboard error: %s", e)
        return render_template('geoip_dashboard.html', all_geo_ip=[], ip_count_by_country=[])


@app.route('/error')
def error_dashboard():
    if not controller.is_ready:
        return render_unavailable()

    try:
        error_logs_by_levels = controller.error_log_service.get_error_logs_by_levels()
        unique_pids_by_level = controller.error_log_service.get_unique_pids_by_level()
        sum_of_pids = controller.error_log_service.get_sum_of_pids()
        sum_of_errors = controller.error_log_service.get_sum_of_errors()
        return render_template('error_dashboard.html', 
                               error_logs_by_levels=error_logs_by_levels, 
                               unique_pids_by_level=unique_pids_by_level,
                               sum_of_pids=sum_of_pids, 
                               sum_of_errors=sum_of_errors)
    except Exception as e:
        logger.exception("Error dashboard error: %s", e)
        return render_template('error_dashboard.html',
                               error_logs_by_levels=[],
                               unique_pids_by_level=[],
                               sum_of_pids=0,
                               sum_of_errors=0)



if __name__ == '__main__':
    app.run(debug=True)