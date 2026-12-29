package cz.datahome.graylog.cloudflare.codec;

import com.google.inject.assistedinject.Assisted;
import com.google.inject.assistedinject.AssistedInject;
import cz.datahome.graylog.cloudflare.util.MiniJson;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.graylog2.plugin.Message;
import org.graylog2.plugin.MessageFactory;
import org.graylog2.plugin.configuration.Configuration;
import org.graylog2.plugin.configuration.ConfigurationRequest;
import org.graylog2.plugin.inputs.annotations.ConfigClass;
import org.graylog2.plugin.inputs.annotations.FactoryClass;
import org.graylog2.plugin.inputs.codecs.AbstractCodec;
import org.graylog2.plugin.inputs.codecs.Codec;
import org.graylog2.plugin.journal.RawMessage;
import org.joda.time.DateTime;

@org.graylog2.plugin.inputs.annotations.Codec(name="cloudflare-json-v1", displayName="Cloudflare JSON")
public final class CloudflareCodec
extends AbstractCodec {
    public static final String NAME = "cloudflare-json-v1";
    private final MessageFactory messageFactory;

    @AssistedInject
    public CloudflareCodec(@Assisted Configuration configuration, MessageFactory messageFactory) {
        super(configuration);
        this.messageFactory = messageFactory;
    }

    @Override
    public Optional<Message> decodeSafe(@Nonnull RawMessage rawMessage) {
        final Map<String, Object> data;
        try {
            data = MiniJson.asObject(MiniJson.parse(new String(rawMessage.getPayload(), StandardCharsets.UTF_8)));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
        DateTime timestamp = rawMessage.getTimestamp();
        Object eventTime = data.get("cf_event_timestamp");
        if (eventTime instanceof String && !((String) eventTime).isBlank()) {
            try {
                timestamp = DateTime.parse((String) eventTime);
            } catch (IllegalArgumentException e) {
                // keep the receive time if Cloudflare sends an unparsable value
            }
        }
        String source = stringValue(data.get("cf_source"), "cloudflare");
        Message message = this.messageFactory.createMessage(buildSummary(data), source, timestamp);
        for (Map.Entry<String, Object> entry : data.entrySet()) {
            String key = entry.getKey();
            if ("cf_source".equals(key) || "cf_event_timestamp".equals(key)) {
                continue;
            }
            Object value = normalizeFieldValue(entry.getValue());
            if (value != null) {
                message.addField(key, value);
            }
        }
        return Optional.of(message);
    }

    private static String buildSummary(Map<String, Object> data) {
        String type = stringValue(data.get("cf_event_type"), "event");
        String host = stringValue(data.get("cf_hostname"), "");
        String target = host + stringValue(data.get("cf_path"), "");
        switch (type) {
            case "http_request": {
                String status = stringValue(data.get("cf_status"), "");
                return "Cloudflare HTTP " + stringValue(data.get("cf_method"), "HTTP") + " "
                        + (target.isBlank() ? "Cloudflare request" : target) + (status.isBlank() ? "" : " -> " + status);
            }
            case "http_aggregate":
                return "Cloudflare HTTP aggregate " + stringValue(data.get("cf_request_count"), "0") + " request(s) to " + target;
            case "security_event":
                return "Cloudflare security " + stringValue(data.get("cf_security_action"), "event") + " " + target;
            case "dns_query": {
                String code = stringValue(data.get("cf_dns_response_code"), "");
                return "Cloudflare DNS " + stringValue(data.get("cf_dns_query_type"), "DNS") + " "
                        + stringValue(data.get("cf_dns_query_name"), host) + (code.isBlank() ? "" : " -> " + code);
            }
            case "dns_nxdomain":
                return "Cloudflare DNS NXDOMAIN " + stringValue(data.get("cf_dns_query_name"), host);
            default:
                return "Cloudflare " + type;
        }
    }

    private static String stringValue(Object object, String string) {
        return object == null ? string : String.valueOf(object);
    }

    private static Object normalizeFieldValue(Object object) {
        if (object == null || object instanceof String || object instanceof Number || object instanceof Boolean) {
            return object;
        }
        if (object instanceof List) {
            List list = (List)object;
            boolean bl = true;
            for (Object e : list) {
                if (e == null || e instanceof String || e instanceof Number || e instanceof Boolean) continue;
                bl = false;
                break;
            }
            if (bl) {
                return list;
            }
        }
        return MiniJson.stringify(object);
    }

    public static final class Descriptor
    extends AbstractCodec.Descriptor {
        @Inject
        public Descriptor() {
            super("Cloudflare JSON");
        }
    }

    @ConfigClass
    public static final class Config
    extends AbstractCodec.Config {
        public ConfigurationRequest getRequestedConfiguration() {
            return new ConfigurationRequest();
        }

        public void overrideDefaultValues(@Nonnull ConfigurationRequest configurationRequest) {
        }
    }

    @FactoryClass
    public static interface Factory
    extends Codec.Factory<CloudflareCodec> {
        public CloudflareCodec create(Configuration configuration);

        public Config getConfig();

        public Descriptor getDescriptor();
    }
}

