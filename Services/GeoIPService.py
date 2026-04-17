from DAO.GeoIPDao import GeoIPDAO

class GeoIPService:
    def __init__(self, connection):
        self.geo_ip_dao = GeoIPDAO()
        self.connection = connection

    def get_geo_ip_by_ip(self, ip_address):
        geo_ip = self.geo_ip_dao.get_geo_ip_by_ip(ip_address, self.connection)
        return geo_ip.__dict__ if geo_ip else None

    def get_all_geo_ip(self, limit=1000):
        geo_ip_list = self.geo_ip_dao.get_all_geo_ip(self.connection, limit)
        return [geo_ip.__dict__ for geo_ip in geo_ip_list]
    
    def get_ip_count_by_country(self):
        return self.geo_ip_dao.get_ip_count_by_country(self.connection)