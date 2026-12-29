package cz.datahome.graylog.cloudflare;

import java.net.URI;
import java.util.Collections;
import java.util.Set;
import org.graylog2.plugin.PluginMetaData;
import org.graylog2.plugin.ServerStatus;
import org.graylog2.plugin.Version;

public final class CloudflarePluginMetaData
implements PluginMetaData {
    public static final Version VERSION = Version.from((int)1, (int)3, (int)0);
    public static final Version REQUIRED_GRAYLOG_VERSION = Version.from((int)7, (int)1, (int)9);

    public String getUniqueId() {
        return "cz.datahome.graylog.cloudflare.CloudflarePlugin";
    }

    public String getName() {
        return "Cloudflare API Input";
    }

    public String getAuthor() {
        return "Datahome";
    }

    public URI getURL() {
        return URI.create("https://developers.cloudflare.com/analytics/graphql-api/");
    }

    public Version getVersion() {
        return VERSION;
    }

    public String getDescription() {
        return "Polls Cloudflare GraphQL Analytics API and ingests HTTP, security/firewall and optional all-query DNS analytics into Graylog.";
    }

    public Version getRequiredVersion() {
        return REQUIRED_GRAYLOG_VERSION;
    }

    public Set<ServerStatus.Capability> getRequiredCapabilities() {
        return Collections.emptySet();
    }
}

