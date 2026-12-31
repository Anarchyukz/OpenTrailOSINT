package uk.co.opentrail.osint

import android.util.Base64
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection

/**
 * OpenTrail's on-device research engine.
 * Network work is deliberately synchronous here; callers must dispatch it to Dispatchers.IO.
 */
object ReconEngine {
    data class Finding(val heading: String, val value: String)

    fun run(tool: String, raw: String): String {
        val input = raw.trim()
        require(input.isNotBlank()) { "Enter a value to investigate." }
        return when (tool) {
            "DNS lookup" -> dns(input)
            "Domain RDAP" -> rdapDomain(hostFrom(input))
            "IP intelligence" -> rdapIp(input)
            "Certificate transparency" -> certificates(hostFrom(input))
            "URL inspection" -> inspectUrl(input)
            "TLS certificate" -> tls(input)
            "Username check" -> username(input)
            "Email analysis" -> email(input)
            "SHA-256" -> digest("SHA-256", input)
            "SHA-1" -> digest("SHA-1", input)
            "MD5" -> digest("MD5", input)
            "Base64 encode" -> Base64.encodeToString(input.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
            "Base64 decode" -> String(Base64.decode(input, Base64.DEFAULT), Charsets.UTF_8)
            "URL encode" -> java.net.URLEncoder.encode(input, "UTF-8")
            "URL decode" -> java.net.URLDecoder.decode(input, "UTF-8")
            else -> "This tool is not available yet."
        }
    }

    private fun hostFrom(value: String): String {
        val candidate = if (value.contains("://")) value else "https://$value"
        val host = URI(candidate).host ?: value.substringBefore('/').substringBefore(':')
        return host.trim().trimEnd('.').lowercase().also { validateHost(it) }
    }

    private fun validateHost(host: String) {
        require(host.isNotBlank() && host.length <= 253 && host.matches(Regex("(?i)^[a-z0-9.-]+$"))) {
            "Enter a valid hostname."
        }
        require(!host.startsWith(".") && !host.endsWith(".") && ".." !in host) { "Invalid hostname." }
    }

    private fun dns(value: String): String {
        val host = hostFrom(value)
        val addresses = InetAddress.getAllByName(host)
        return buildString {
            appendLine("DNS results for $host")
            appendLine()
            addresses.forEach { address ->
                appendLine(if (address is java.net.Inet6Address) "AAAA  " + address.hostAddress else "A     " + address.hostAddress)
            }
            appendLine()
            append("Resolver: Android system DNS")
        }
    }

    private fun rdapDomain(host: String): String {
        val json = getJson("https://rdap.org/domain/$host")
        return buildString {
            appendLine("RDAP domain record")
            appendLine("Domain: $host")
            appendLine("Handle: " + json.optString("handle", "Not supplied"))
            val status = json.optJSONArray("status")
            if (status != null) {
                appendLine("Status: " + (0 until status.length()).joinToString(", ") { status.optString(it) })
            }
            val nameservers = json.optJSONArray("nameservers")
            if (nameservers != null && nameservers.length() > 0) {
                appendLine("Nameservers:")
                for (i in 0 until nameservers.length()) appendLine("  " + nameservers.optJSONObject(i)?.optString("ldhName", "Unknown"))
            }
            val events = json.optJSONArray("events")
            if (events != null) {
                for (i in 0 until events.length()) {
                    val event = events.optJSONObject(i) ?: continue
                    appendLine(event.optString("eventAction") + ": " + event.optString("eventDate"))
                }
            }
            appendLine()
            append("Source: rdap.org (public registration data; fields vary by registry)")
        }
    }

    private fun rdapIp(value: String): String {
        val address = InetAddress.getByName(value)
        require(address.hostAddress.equals(value, true) || value.contains(":")) { "Enter a literal IPv4 or IPv6 address." }
        require(!address.isAnyLocalAddress && !address.isLoopbackAddress && !address.isLinkLocalAddress && !address.isSiteLocalAddress) {
            "Private, loopback and link-local addresses are not sent to public lookup services."
        }
        val json = getJson("https://rdap.org/ip/${address.hostAddress}")
        return buildString {
            appendLine("IP RDAP record")
            appendLine("Query: ${address.hostAddress}")
            appendLine("Name: " + json.optString("name", "Not supplied"))
            appendLine("Handle: " + json.optString("handle", "Not supplied"))
            appendLine("Start address: " + json.optString("startAddress", "Not supplied"))
            appendLine("End address: " + json.optString("endAddress", "Not supplied"))
            appendLine("Country: " + json.optString("country", "Not supplied"))
            appendLine("Type: " + json.optString("type", "Not supplied"))
            appendLine()
            append("Source: rdap.org")
        }
    }

    private fun certificates(host: String): String {
        val connection = URL("https://crt.sh/?q=%25.${host}&output=json").openConnection() as HttpURLConnection
        connection.connectTimeout = 12000
        connection.readTimeout = 15000
        connection.setRequestProperty("User-Agent", "OpenTrailOSINT/2.0")
        try {
            val body = connection.inputStream.bufferedReader().use { it.readText() }
            val array = org.json.JSONArray(body)
            if (array.length() == 0) return "No certificate records returned for $host."
            val seen = linkedSetOf<String>()
            val lines = StringBuilder("Certificate transparency results for $host\n\n")
            for (i in 0 until array.length()) {
                val item = array.optJSONObject(i) ?: continue
                val names = item.optString("name_value").split("\n")
                names.forEach { if (it.isNotBlank()) seen.add(it.trim()) }
                if (seen.size >= 100) break
            }
            seen.forEach { lines.appendLine(it) }
            lines.appendLine("\nShowing up to 100 unique names from crt.sh.")
            lines.append("Source: Certificate Transparency logs; records do not prove a host is live.")
            return lines.toString()
        } finally {
            connection.disconnect()
        }
    }

    private fun inspectUrl(raw: String): String {
        val candidate = if (raw.contains("://")) raw else "https://$raw"
        val uri = URI(candidate)
        val host = uri.host ?: error("Could not parse the URL hostname.")
        validateHost(host)
        require(uri.scheme.equals("https", true) || uri.scheme.equals("http", true)) { "Only HTTP and HTTPS URLs are supported." }
        return buildString {
            appendLine("URL structure")
            appendLine("Host: $host")
            appendLine("Scheme: ${uri.scheme}")
            appendLine("Port: ${if (uri.port == -1) "Default" else uri.port}")
            appendLine("Path: ${uri.rawPath.ifBlank { "/" }}")
            appendLine("Query present: ${uri.rawQuery != null}")
            appendLine("Fragment present: ${uri.rawFragment != null}")
            appendLine("User-info present: ${uri.rawUserInfo != null}")
            appendLine("Punycode: ${host.contains("xn--", true)}")
            appendLine("IP literal: ${host.matches(Regex("^[0-9.]+$")) || host.contains(":")}")
            appendLine()
            append("Local parsing only. No request was sent to the target.")
        }
    }

    private fun tls(raw: String): String {
        val host = hostFrom(raw)
        val connection = URL("https://$host").openConnection() as HttpsURLConnection
        connection.connectTimeout = 10000
        connection.readTimeout = 10000
        connection.requestMethod = "HEAD"
        connection.instanceFollowRedirects = false
        connection.setRequestProperty("User-Agent", "OpenTrailOSINT/2.0")
        try {
            connection.connect()
            val cert = connection.serverCertificates.firstOrNull() as? java.security.cert.X509Certificate
                ?: error("The server did not provide an X.509 certificate.")
            return buildString {
                appendLine("TLS certificate for $host")
                appendLine("Subject: ${cert.subjectX500Principal.name}")
                appendLine("Issuer: ${cert.issuerX500Principal.name}")
                appendLine("Valid from: ${cert.notBefore}")
                appendLine("Valid until: ${cert.notAfter}")
                appendLine("Currently within validity dates: ${runCatching { cert.checkValidity(); true }.getOrDefault(false)}")
                appendLine("HTTP response: ${connection.responseCode}")
                appendLine()
                append("Certificate is presented by the endpoint; this is not a full security audit.")
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun username(raw: String): String {
        val name = raw.removePrefix("@").trim()
        require(name.matches(Regex("^[A-Za-z0-9-]{1,39}$"))) { "Enter a valid GitHub-style username." }
        val json = getJson("https://api.github.com/users/$name")
        return buildString {
            appendLine("Public GitHub profile")
            appendLine("Username: " + json.optString("login", name))
            appendLine("Name: " + json.optString("name", "Not supplied"))
            appendLine("Profile: " + json.optString("html_url", "Not supplied"))
            appendLine("Public repositories: " + json.optInt("public_repos", 0))
            appendLine("Followers: " + json.optInt("followers", 0))
            appendLine("Created: " + json.optString("created_at", "Not supplied"))
            appendLine()
            append("Source: GitHub public API. A profile match does not establish real-world identity.")
        }
    }

    private fun email(raw: String): String {
        val email = raw.trim()
        require(email.matches(Regex("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$"))) { "Enter a valid email address." }
        val domain = email.substringAfter("@").lowercase()
        val addresses = runCatching { InetAddress.getAllByName(domain).map { it.hostAddress }.distinct() }
            .getOrElse { emptyList() }
        return buildString {
            appendLine("Email syntax and domain check")
            appendLine("Address: $email")
            appendLine("Domain: $domain")
            appendLine("Syntax: Valid basic email format")
            appendLine("Domain DNS: ${if (addresses.isEmpty()) "No A/AAAA response" else addresses.joinToString()}")
            appendLine()
            append("This does not verify mailbox existence, ownership, or deliverability.")
        }
    }

    private fun digest(algorithm: String, value: String): String =
        MessageDigest.getInstance(algorithm).digest(value.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private fun getJson(address: String): JSONObject {
        val connection = URL(address).openConnection() as HttpURLConnection
        connection.connectTimeout = 12000
        connection.readTimeout = 15000
        connection.setRequestProperty("Accept", "application/rdap+json, application/json")
        connection.setRequestProperty("User-Agent", "OpenTrailOSINT/2.0")
        try {
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val body = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            if (code !in 200..299) error("Public lookup returned HTTP $code: ${body.take(240)}")
            return JSONObject(body)
        } finally {
            connection.disconnect()
        }
    }
}
