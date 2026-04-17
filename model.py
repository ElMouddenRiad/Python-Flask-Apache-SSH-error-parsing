# model.py
from datetime import datetime

class WebLog:
    def __init__(self, client_ip, date, method, url, status_code, bytes_sent, referrer, user_agent):
        self.client_ip = client_ip
        self.date = date
        self.method = method
        self.url = url
        self.status_code = status_code
        self.bytes_sent = bytes_sent
        self.referrer = referrer
        self.user_agent = user_agent

class SecurityLog:
    def __init__(self, date, event, client_ip, port):
        self.date = date
        self.event = event
        self.client_ip = client_ip
        self.port = port

class GeoIP:
    def __init__(self, ip_address, country, city, latitude, longitude, id=None):
        self.id = id
        self.ip_address = ip_address
        self.country = country
        self.city = city
        self.latitude = latitude
        self.longitude = longitude

class UserAgent:
    def __init__(self, user_agent_string, browser, os):
        self.user_agent_string = user_agent_string
        self.browser = browser
        self.os = os

class ErrorLog:
    def __init__(self, date, level, message, client_ip=None, pid=None, full_message=None):
        self.date = date
        self.level = level
        self.message = message
        self.client_ip = client_ip
        self.pid = pid
        self.full_message = full_message

