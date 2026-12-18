"""Validation of network settings entered in the portal."""
import ipaddress


def network_settings(form: dict) -> tuple[dict, dict]:
    """Validate the network form. Returns (clean values, errors by field)."""
    errors: dict[str, str] = {}
    clean: dict[str, str] = {}

    nets = {}
    for field, label in (("mgmt_subnet", "Management subnet"), ("data_subnet", "Data subnet")):
        raw = (form.get(field) or "").strip()
        try:
            net = ipaddress.IPv4Network(raw, strict=True)
            if not 8 <= net.prefixlen <= 30:
                raise ValueError
            nets[field] = net
            clean[field] = str(net)
        except ValueError:
            errors[field] = f"{label} must be a network like 10.254.254.0/24 (prefix /8 to /30)."

    def ip_field(field, label, inside=None):
        raw = (form.get(field) or "").strip()
        try:
            ip = ipaddress.IPv4Address(raw)
        except ValueError:
            errors[field] = f"{label} must be an IPv4 address."
            return
        net = nets.get(inside) if inside else None
        if net is not None:
            if ip not in net:
                errors[field] = f"{label} must be inside {net}."
                return
            if ip in (net.network_address, net.broadcast_address):
                errors[field] = f"{label} cannot be the network or broadcast address."
                return
        clean[field] = str(ip)

    ip_field("manager_mgmt_ip", "Manager management IP", inside="mgmt_subnet")
    ip_field("default_gateway", "Default gateway", inside="data_subnet")
    ip_field("default_dns", "Default DNS")

    if "mgmt_subnet" in nets and "data_subnet" in nets and nets["mgmt_subnet"].overlaps(nets["data_subnet"]):
        errors["data_subnet"] = "Data subnet must not overlap the management subnet."
    return clean, errors


def generator_login(form: dict, has_stored_password: bool) -> tuple[dict, dict]:
    errors: dict[str, str] = {}
    username = (form.get("gen_username") or "").strip()
    password = form.get("gen_password") or ""
    if not username or not username.replace("-", "").replace("_", "").isalnum() or len(username) > 32:
        errors["gen_username"] = "Use a Linux user name (letters, digits, - and _)."
    if not password and not has_stored_password:
        errors["gen_password"] = "Enter the generators' default password."
    return {"gen_username": username, "gen_password": password}, errors
