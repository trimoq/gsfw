# GSFW - Game Server FireWall

Allow your friends to access your game servers authenticated by OIDC.

This project consists of two parts:
- A small daemon, `gsfwd`, that is allowed to open a certain set of ports in the fireall for specific IPs
- A web service, `gsfw_web`, that authenticates visitors using OIDC and allows them to open their IP in the firewall. It communicates with `gsfwd` via UDS so if `gsfw_web` were to be compromized, that process does not have elevated privileges.

# Configuration
Adjust the `config_web.toml` and `config_daemon.toml` config files.

### Encryption
The `secret_key` has to match on both sides and has to be base64 encoded.
You can use `openssl` to generate the key.

```
openssl rand -base64 32
8kCFzoVremg5YxSrSZQxza8XQNsr4iacpSlgRpCSGrI=
```
And then set it in the toml:

```
secret_key = "8kCFzoVremg5YxSrSZQxza8XQNsr4iacpSlgRpCSGrI="
```
## Configuration - Daemon
The `allowed_uid` and `allowed_gid` are the UID/GID of the **web** component, to limit who can connect to the UDS.
With `owner_uid` and `owner_gid` you control thte owner of the UDS (the daemon process).

### Firewall
Your firewall has to be set up so that `gsfwd` can put it's rules in an appropriate chain.
Creat it using your favorite method, follow this layout:
```
table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		...
		jump gsfwd
        ...
	}

	chain gsfwd {		
	}
}
```

The names of the table (`filter`) and chain (`gsfwd`) can be adjusted in the `firewall.table` and `firewall.jump_chain` properties

### Rules
Specify rules for the services following this example:

```
[[rules.service]]
name = "minecraft"
protocol = "Tcp"
ports = [9000, 8000]
```


## Configuration - Web
The web process uses OIDC to authenticate users and communicates with the daemon via UDS.
Ensure the encryption and socket parameters are matching.

### OIDC Authentication

Ensure the following properties are set up accodring to your IDP:
- `app_url`, e.g. `https://gsfw.example.com`
- `issuer`, e.g. `https://your-idp.exapmle.com/realms/your-realm` for keycloak
- `client_id` and `client_secret` as specified in the IDP

### Authorization
Roles specific for gsfw can have a prefix. That's controlled with `role_prefix`, e.g. `role_prefix = "gsfw_"`

If you want to require a user to have a specific role to acess the service at all, specify the role in `mandatory_role`.

### Services
Configure your `core.services[]` as follows:
If a user has **any** of the specified roles, they will be granted access.
```
[[core.services]]
name = "minecraft"
roles = ["mc_player"]
icon = "mdi-pickaxe"
```

# Running:

Ensure the `gsfwd` executable has the `net_admin` capabilities:

```
cargo build --release
sudo setcap 'cap_net_admin+ep' target/release/gsfwd
./target/release/gsfwd
```


