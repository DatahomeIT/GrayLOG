package cz.datahome.graylog.cloudflare.input;

import com.codahale.metrics.MetricRegistry;
import com.google.inject.assistedinject.Assisted;
import com.google.inject.assistedinject.AssistedInject;
import cz.datahome.graylog.cloudflare.codec.CloudflareCodec;
import cz.datahome.graylog.cloudflare.transport.CloudflareTransport;
import jakarta.inject.Inject;
import org.graylog2.plugin.LocalMetricRegistry;
import org.graylog2.plugin.ServerStatus;
import org.graylog2.plugin.configuration.Configuration;
import org.graylog2.plugin.inputs.MessageInput;
import org.graylog2.plugin.inputs.annotations.ConfigClass;
import org.graylog2.plugin.inputs.annotations.FactoryClass;
import org.graylog2.plugin.inputs.codecs.Codec;
import org.graylog2.plugin.inputs.transports.Transport;

public final class CloudflareInput
extends MessageInput {
    public static final String NAME = "Cloudflare API";

    @AssistedInject
    public CloudflareInput(@Assisted Configuration configuration, CloudflareTransport.Factory factory, CloudflareCodec.Factory codecFactory, Config config, Descriptor descriptor, MetricRegistry metricRegistry, LocalMetricRegistry localMetricRegistry, ServerStatus serverStatus) {
        super(metricRegistry, configuration, (Transport)factory.create(configuration), localMetricRegistry, (Codec)codecFactory.create(configuration), (MessageInput.Config)config, (MessageInput.Descriptor)descriptor, serverStatus);
    }

    public boolean onlyOnePerCluster() {
        return false; // one input per zone
    }

    public static final class Descriptor
    extends MessageInput.Descriptor {
        @Inject
        public Descriptor() {
            super(CloudflareInput.NAME, false, "https://developers.cloudflare.com/analytics/graphql-api/");
        }

        public String getDescription() {
            return "Poll Cloudflare GraphQL analytics and ingest HTTP, security/firewall and optional all-query DNS analytics.";
        }
    }

    @ConfigClass
    public static final class Config
    extends MessageInput.Config {
        @Inject
        public Config(CloudflareTransport.Factory factory, CloudflareCodec.Factory codecFactory) {
            super((Transport.Config)factory.getConfig(), (Codec.Config)codecFactory.getConfig());
        }
    }

    @FactoryClass
    public static interface Factory
    extends MessageInput.Factory<CloudflareInput> {
        public CloudflareInput create(Configuration configuration);

        public Config getConfig();

        public Descriptor getDescriptor();
    }
}

