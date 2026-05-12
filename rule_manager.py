
class RuleManager:
    def __init__(self):
        self.blocked_ips = set()
        self.blocked_apps = set()
        self.blocked_domains = []

    def block_ip(self, ip):
        self.blocked_ips.add(ip)

    def block_app(self, app):
        self.blocked_apps.add(app)

    def block_domain(self, domain):
        self.blocked_domains.append(domain)

    def is_blocked(self, src_ip, app, sni):
        if src_ip in self.blocked_ips:
            return True

        if app in self.blocked_apps:
            return True

        for domain in self.blocked_domains:
            if domain in sni:
                return True

        return False
