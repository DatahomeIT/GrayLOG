package cz.datahome.graylog.cloudflare;

import cz.datahome.graylog.cloudflare.CloudflareModule;
import cz.datahome.graylog.cloudflare.CloudflarePluginMetaData;
import java.util.Collection;
import java.util.Collections;
import org.graylog2.plugin.Plugin;
import org.graylog2.plugin.PluginMetaData;
import org.graylog2.plugin.PluginModule;

public final class CloudflarePlugin
implements Plugin {
    public PluginMetaData metadata() {
        return new CloudflarePluginMetaData();
    }

    public Collection<PluginModule> modules() {
        return Collections.singletonList(new CloudflareModule());
    }
}

