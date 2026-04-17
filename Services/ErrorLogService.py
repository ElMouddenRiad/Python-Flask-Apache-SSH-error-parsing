from DAO.ErrorLogDao import ErrorLogDAO

class ErrorLogService:
    def __init__(self, connection):
        self.error_log_dao = ErrorLogDAO()
        self.connection = connection

    def get_error_logs_by_levels(self):
        return self.error_log_dao.get_error_logs_by_levels(self.connection)

    def get_unique_pids_by_level(self):
        return self.error_log_dao.get_unique_pids_by_level(self.connection)

    def get_sum_of_pids(self):
        return self.error_log_dao.get_sum_of_pids(self.connection)

    def get_sum_of_errors(self):
        return self.error_log_dao.get_sum_of_errors(self.connection)