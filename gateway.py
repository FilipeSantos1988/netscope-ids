# ============================================================
#          GATEWAY - For now, it's only being used as support. 
# =============================================================
class Gateway:
    def __init__(self, gateway_mac, gateway_ip):
        self.gateway_mac = gateway_mac
        self.gateway_ip = gateway_ip

    def get_mac(self):
        return self.gateway_mac

    def get_ip(self):
        return self.gateway_ip
