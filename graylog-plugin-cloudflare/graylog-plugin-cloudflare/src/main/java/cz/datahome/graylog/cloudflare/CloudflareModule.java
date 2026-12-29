package cz.datahome.graylog.cloudflare;

import cz.datahome.graylog.cloudflare.codec.CloudflareCodec;
import cz.datahome.graylog.cloudflare.input.CloudflareInput;
import cz.datahome.graylog.cloudflare.transport.CloudflareTransport;
import org.graylog2.plugin.PluginModule;

public final class CloudflareModule
extends PluginModule {
    protected void configure() {
        this.addMessageInput(CloudflareInput.class);
        this.addTransport("cloudflare-api-transport-v1", CloudflareTransport.class);
        this.addCodec("cloudflare-json-v1", CloudflareCodec.class);
    }
}

