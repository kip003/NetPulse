# NetPulse SSH CSV Import Guide

This guide explains how to format your CSV file for importing devices and saved sessions into the NetPulse SSH Fleet Manager.

## Mandatory Columns
The CSV parser is highly flexible and case-insensitive, but it **requires** at least one column identifying the network address.

- **`ip`** (or `host`, `hostname`, `address`, `ip_address`) - The target IP address or Fully Qualified Domain Name (FQDN).

## Standard Columns
You can include any of the following standard columns to configure your hosts. 
*(Note: NetPulse will automatically match common variations of these column names).*

| Column Name | Common Variations | Description | Default |
|-------------|-------------------|-------------|---------|
| **`id`** | `session_id`, `device_id`, `slug` | Unique identifier for the host. | Automatically generated if blank. |
| **`name`** | `display_name`, `description` | Human-readable display name. | Falls back to ID or IP. |
| **`port`** | `ssh_port` | Target SSH port. | `22` |
| **`username`** | `user`, `ssh_user` | Required SSH username. | `admin` |
| **`device_type`**| `type`, `platform`, `os` | Device platform (`fortigate`, `cisco_ios`, `junos`, `linux`, `generic`). | `fortigate` (or global default) |
| **`groups`** | `categories`, `lists` | Comma, semicolon, or pipe-separated list of group tags. | None |
| **`legacy_ssh`** | `legacy`, `legacy_mode` | Set to `true`, `1`, or `yes` to enable legacy SSH (Diffie-Hellman SHA1, CBC ciphers, ssh-rsa). | `false` |

## Metadata & Tags
You can attach arbitrary metadata tags (like customer names, SLAs, or regions) to your hosts. This powers NetPulse's filtering capabilities. There are two ways to do this:

### Option 1: Dedicated Tags Column
Include a column named `tags`, `metadata`, or `labels`. Format the values as key-value pairs separated by commas, semicolons, or pipes. 
*Example:* `customer=AcmeCorp, region=US-East, sla=platinum`

### Option 2: Magic Extra Columns
NetPulse automatically converts **any unrecognized column** in your CSV into a metadata tag! 
For example, if your CSV has a column named `customer` and a column named `region`, those will automatically become tags attached to the device (`customer=AcmeCorp`, `region=US-East`).

---

## Example `hosts.csv`

```csv
ip,name,groups,username,device_type,customer,region,sla,legacy_ssh
192.168.10.1,FG-Core-Primary,"fortigates,production",admin,fortigate,AcmeCorp,US-East,platinum,false
10.200.1.1,FG-Branch-NAAS-01,"fortigates,naas-customers",admin,fortigate,AlphaLogistics,US-Central,gold,false
10.200.2.1,FG-Branch-NAAS-02,"fortigates,naas-customers",admin,fortigate,BetaRetail,US-West,silver,false
172.16.0.254,Legacy-Dist-Switch,"switches,legacy-dc",netadmin,cisco_ios,InternalIT,HQ,standard,true
```

## Security Note on Passwords
**Do not** put passwords in the CSV file. In adherence to secure credential caching policies, NetPulse does not store plaintext passwords on disk or ingest them via CSV. The NetPulse UI will prompt you once per unique username during session or batch execution and securely cache the password in-memory.
