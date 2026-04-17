from DAO.WebLogDao import WebLogDAO
from model import WebLog, SecurityLog
from collections import defaultdict

class WebLogService:
    def __init__(self, connection):
        self.web_log_dao = WebLogDAO()
        self.connection = connection

    def add_web_log(self, log_data):
        web_log = WebLog(**log_data)
        self.web_log_dao.insert_web_log(web_log, self.connection)

    def add_security_log(self, log_data):
        security_log = SecurityLog(**log_data)
        # Kept for backward compatibility: security insertion is managed by SecurityLogService.
        return security_log

    def get_requested_files(self, connection):
        requested_files = self.web_log_dao.get_requested_files(connection)
        return requested_files

    def get_visitors_per_day(self, connection):
        visitors_per_day = defaultdict(int)
        daily_unique_visitors = self.web_log_dao.get_unique_visitors_per_day(connection)
        for date, count in daily_unique_visitors:
            visitors_per_day[date] = count
        return visitors_per_day
    
    def get_static_requests(self, connection):
        return self.web_log_dao.get_static_requests(connection)

    def get_visitor_hostnames_and_ips(self, connection):
        return self.web_log_dao.get_visitor_hostnames_and_ips(connection)

    def get_referrer_urls(self, connection):
        return self.web_log_dao.get_referrer_urls(connection)
    
    def get_time_distribution(self):
        return self.web_log_dao.get_time_distribution(self.connection)
    
    
    def get_web_dashboard_data(self, connection):
        unique_visitors_per_day = self.web_log_dao.get_unique_visitors_per_day(connection)
        hits_per_day = self.web_log_dao.get_hits_per_day(connection)
        requested_files = self.web_log_dao.get_requested_files(connection)
        static_requests = self.web_log_dao.get_static_requests(connection)
        visitor_hostnames_and_ips = self.web_log_dao.get_visitor_hostnames_and_ips(connection)
        referrer_urls = self.web_log_dao.get_referrer_urls(connection)


        # hits + visitors per day
        combined_data = {}
        for visitors in unique_visitors_per_day:
            combined_data[visitors[0]] = {'visitors': visitors[1], 'hits': 0}
        for hits in hits_per_day:
            if hits[0] in combined_data:
                combined_data[hits[0]]['hits'] = hits[1]
            else:
                combined_data[hits[0]] = {'visitors': 0, 'hits': hits[1]}

        combined_list = [(day, data['hits'], data['visitors']) for day, data in combined_data.items()]
        combined_list.sort(key=lambda x: x[0])
        combined_list = combined_list[-30:]

        # totaux
        total_unique_visitors = self.web_log_dao.get_total_unique_visitors(connection)
        total_requested_files = sum(item['hits'] for item in requested_files)
        total_static_requests = sum(item['hits'] for item in static_requests)
        total_visitor_hostnames_and_ips = total_unique_visitors
        total_referrer_urls = len(referrer_urls)
        total_requests = sum(item[1] for item in hits_per_day)

        return {
            'unique_visitors_per_day': combined_list,
            'requested_files': requested_files,
            'static_requests': static_requests,
            'visitor_hostnames_and_ips': visitor_hostnames_and_ips,
            'referrer_urls': referrer_urls,
            'totals': {
                'total_unique_visitors': total_unique_visitors,
                'total_requested_files': total_requested_files,
                'total_static_requests': total_static_requests,
                'total_visitor_hostnames_and_ips': total_visitor_hostnames_and_ips,
                'total_referrer_urls': total_referrer_urls,
                'total_requests': total_requests,
            }
        }
