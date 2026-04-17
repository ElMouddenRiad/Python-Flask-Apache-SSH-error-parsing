# UserAgentService.py
from DAO.UserAgentDao import UserAgentDAO
from model import WebLog, UserAgent

class UserAgentService:
    def __init__(self, connection):
        self.user_agent_dao = UserAgentDAO()
        self.connection = connection

    def get_user_agent_stats(self, connection):
        browser_stats = self.user_agent_dao.get_browser_stats(connection)
        os_stats = self.user_agent_dao.get_os_stats(connection)

        return {
            'browser_stats': browser_stats,
            'os_stats': os_stats
        }
