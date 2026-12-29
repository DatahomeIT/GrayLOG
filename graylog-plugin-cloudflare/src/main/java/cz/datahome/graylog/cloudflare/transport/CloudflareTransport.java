package cz.datahome.graylog.cloudflare.transport;

import com.codahale.metrics.MetricSet;
import com.google.inject.assistedinject.Assisted;
import com.google.inject.assistedinject.AssistedInject;
import cz.datahome.graylog.cloudflare.util.MiniJson;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.concurrent.ConcurrentHashMap;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Locale;
import java.util.function.Consumer;
import java.util.function.Function;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.graylog2.plugin.InputFailureRecorder;
import org.graylog2.plugin.configuration.Configuration;
import org.graylog2.plugin.configuration.ConfigurationRequest;
import org.graylog2.plugin.configuration.fields.BooleanField;
import org.graylog2.plugin.configuration.fields.ConfigurationField;
import org.graylog2.plugin.configuration.fields.NumberField;
import org.graylog2.plugin.configuration.fields.TextField;
import org.graylog2.plugin.inputs.MessageInput;
import org.graylog2.plugin.inputs.MisfireException;
import org.graylog2.plugin.inputs.annotations.ConfigClass;
import org.graylog2.plugin.inputs.annotations.FactoryClass;
import org.graylog2.plugin.inputs.codecs.CodecAggregator;
import org.graylog2.plugin.inputs.transports.Transport;
import org.graylog2.plugin.journal.RawMessage;
import org.graylog2.security.encryption.EncryptedValueService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class CloudflareTransport
implements Transport {
    private static final Logger LOG = LoggerFactory.getLogger(CloudflareTransport.class);
    public static final String NAME = "cloudflare-api-transport-v1";
    public static final String PLUGIN_VERSION = "1.3.0";
    public static final URI GRAPHQL_ENDPOINT = URI.create("https://api.cloudflare.com/client/v4/graphql");
    public static final String CK_API_TOKEN = "cf_api_token";
    public static final String CK_ZONE_ID = "cf_zone_id";
    public static final String CK_SOURCE = "cf_source";
    public static final String CK_POLL_INTERVAL = "cf_poll_interval_seconds";
    public static final String CK_INITIAL_LOOKBACK = "cf_initial_lookback_seconds";
    public static final String CK_API_LAG = "cf_api_lag_seconds";
    public static final String CK_MAX_EVENTS = "cf_max_events_per_poll";
    public static final String CK_HTTP = "cf_http_requests";
    public static final String CK_SECURITY = "cf_security_events";
    public static final String CK_DNS_NXDOMAIN = "cf_dns_nxdomain";
    public static final String CK_EYEBALL_ONLY = "cf_eyeball_only";
    private static final int DEFAULT_POLL_INTERVAL = 60;
    private static final int DEFAULT_INITIAL_LOOKBACK = 3600;
    private static final int DEFAULT_API_LAG = 300;
    private static final int DEFAULT_MAX_EVENTS = 5000;
    private static final int MIN_POLL_INTERVAL = 30;
    private static final int MAX_EVENTS_LIMIT = 10000;
    private final Configuration configuration;
    private final EncryptedValueService encryptedValueService;
    private final HttpClient httpClient;
    private final AtomicBoolean polling = new AtomicBoolean(false);
    private ScheduledExecutorService executor;
    private volatile boolean running;
    private MessageInput input;
    private InputFailureRecorder inputFailureRecorder;
    private String apiToken;
    private String zoneId;
    private String source;
    private int pollInterval;
    private int initialLookback;
    private int apiLag;
    private int maxEvents;
    private boolean httpEnabled;
    private boolean securityEnabled;
    private boolean dnsEnabled;
    private boolean eyeballOnly;
    private Instant httpCursor;
    private Instant securityCursor;
    private Instant dnsCursor;
    private volatile int httpQueryProfile = 0;
    private static final String HTTP_RAW = "httpRequestsAdaptive";
    private static final String HTTP_AGG = "httpRequestsAdaptiveGroups";
    private static final String SEC = "firewallEventsAdaptive";
    private static final String DNS = "dnsAnalyticsAdaptive";
    private static final int MAX_PAGES_PER_POLL = 25;
    private static final Duration RATE_WINDOW = Duration.ofMinutes(5L);
    /* One Cloudflare quota per token: inputs using the same token share it. */
    private static final class Quota {
        final ArrayDeque<Instant> queryTimes = new ArrayDeque<Instant>();
        volatile Instant blockedUntil = Instant.EPOCH;
    }
    private static final Map<String, Quota> QUOTAS = new ConcurrentHashMap<String, Quota>();
    private Quota quota = new Quota();
    private int queryBudget = 250;
    private Map<String, Limits> limits;
    private volatile int securityQueryProfile = 0;
    private volatile int dnsQueryProfile = 0;

    @AssistedInject
    public CloudflareTransport(@Assisted Configuration configuration, EncryptedValueService encryptedValueService) {
        this.configuration = configuration;
        this.encryptedValueService = encryptedValueService;
        this.httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15L)).followRedirects(HttpClient.Redirect.NEVER).build();
    }

    public void setMessageAggregator(CodecAggregator codecAggregator) {
    }

    public synchronized void launch(MessageInput messageInput) throws MisfireException {
        this.start(messageInput, null);
    }

    public synchronized void launch(MessageInput messageInput, InputFailureRecorder inputFailureRecorder) throws MisfireException {
        this.start(messageInput, inputFailureRecorder);
    }

    private void start(MessageInput messageInput, InputFailureRecorder inputFailureRecorder) throws MisfireException {
        if (this.running) {
            return;
        }
        this.input = Objects.requireNonNull(messageInput, "input");
        this.inputFailureRecorder = inputFailureRecorder;
        this.loadAndValidateConfiguration();
        this.running = true;
        this.limits = null;
        this.quota = QUOTAS.computeIfAbsent(this.apiToken, k -> new Quota());
        this.httpQueryProfile = 0;
        this.securityQueryProfile = 0;
        this.dnsQueryProfile = 0;
        this.executor = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "graylog-cloudflare-api-input");
            thread.setDaemon(true);
            return thread;
        });
        LOG.info("Starting Cloudflare API input for zone {} (HTTP={}, security={}, all DNS queries={}, interval={}s)", new Object[]{this.zoneId, this.httpEnabled, this.securityEnabled, this.dnsEnabled, this.pollInterval});
        this.executor.scheduleWithFixedDelay(this::pollSafely, 0L, this.pollInterval, TimeUnit.SECONDS);
    }

    private void loadAndValidateConfiguration() throws MisfireException {
        this.apiToken = this.decryptToken(this.configuration);
        this.zoneId = CloudflareTransport.trim(this.configuration.getString(CK_ZONE_ID));
        this.source = CloudflareTransport.trim(this.configuration.getString(CK_SOURCE, "cloudflare"));
        this.pollInterval = Math.max(30, this.configuration.getInt(CK_POLL_INTERVAL, 60));
        this.queryBudget = Math.max(10, Math.min(300, this.configuration.getInt("cf_query_budget", 250)));
        this.initialLookback = Math.max(30, this.configuration.getInt(CK_INITIAL_LOOKBACK, 3600));
        this.apiLag = Math.max(0, Math.min(300, this.configuration.getInt(CK_API_LAG, 300)));
        this.maxEvents = Math.max(1, Math.min(10000, this.configuration.getInt(CK_MAX_EVENTS, 10000)));
        this.httpEnabled = this.configuration.getBoolean(CK_HTTP, true);
        this.securityEnabled = this.configuration.getBoolean(CK_SECURITY, true);
        this.dnsEnabled = this.configuration.getBoolean(CK_DNS_NXDOMAIN, false);
        this.eyeballOnly = this.configuration.getBoolean(CK_EYEBALL_ONLY, true);
        if (this.apiToken == null || this.apiToken.isBlank()) {
            throw new MisfireException("Cloudflare API token is not set.");
        }
        if (this.zoneId == null || !this.zoneId.matches("(?i)[0-9a-f]{32}")) {
            throw new MisfireException("Cloudflare Zone ID must be a 32-character hexadecimal zone identifier.");
        }
        if (this.source == null || this.source.isBlank()) {
            this.source = "cloudflare";
        }
        if (!(this.httpEnabled || this.securityEnabled || this.dnsEnabled)) {
            throw new MisfireException("Enable at least one Cloudflare dataset (HTTP, security, or DNS analytics).");
        }
    }

    private String decryptToken(Configuration configuration) {
        try {
            if (configuration.encryptedValueIsSet(CK_API_TOKEN)) {
                return CloudflareTransport.trim(this.encryptedValueService.decrypt(configuration.getEncryptedValue(CK_API_TOKEN)));
            }
        }
        catch (RuntimeException e) {
            LOG.warn("Unable to decrypt Cloudflare API token from encrypted input configuration: {}", new Object[]{e.getMessage()});
        }
        return CloudflareTransport.trim(configuration.getString(CK_API_TOKEN));
    }

    /*
     * WARNING - Removed try catching itself - possible behaviour change.
     */
    private void pollSafely() {
        if (!this.running || !this.polling.compareAndSet(false, true)) {
            return;
        }
        int attempted = 0;
        int succeeded = 0;
        Exception lastError = null;
        try {
            Instant instant;
            Instant end = Instant.now().minusSeconds(this.apiLag).truncatedTo(ChronoUnit.SECONDS);
            if (this.limits == null) {
                this.loadLimits();
            }
            if (this.httpEnabled) {
                ++attempted;
                try {
                    this.pollHttp(end);
                    ++succeeded;
                }
                catch (Exception e) {
                    lastError = e;
                    LOG.warn("Cloudflare HTTP analytics poll failed: {}", new Object[]{CloudflareTransport.concise(e)});
                }
            }
            if (this.securityEnabled) {
                ++attempted;
                try {
                    this.pollSecurity(end);
                    ++succeeded;
                }
                catch (Exception e) {
                    lastError = e;
                    LOG.warn("Cloudflare security events poll failed: {}", new Object[]{CloudflareTransport.concise(e)});
                }
            }
            if (this.dnsEnabled) {
                ++attempted;
                try {
                    this.pollDnsAll(end);
                    ++succeeded;
                }
                catch (Exception e) {
                    lastError = e;
                    LOG.warn("Cloudflare DNS analytics poll failed: {}", new Object[]{CloudflareTransport.concise(e)});
                }
            }
            if (this.inputFailureRecorder != null) {
                if (succeeded > 0) {
                    this.inputFailureRecorder.setRunning();
                } else if (attempted > 0 && lastError != null) {
                    this.inputFailureRecorder.setFailing(CloudflareTransport.class, "All enabled Cloudflare API datasets failed during this poll", (Throwable)lastError);
                }
            }
        }
        finally {
            this.polling.set(false);
        }
    }

    private static final class Limits {
        boolean enabled = true;
        long maxDuration = 86400L;
        long notOlderThan = 86400L;
        int maxPageSize = 10000;
    }

    private void loadLimits() {
        Map<String, Limits> result = new LinkedHashMap<String, Limits>();
        StringBuilder nodes = new StringBuilder();
        for (String name : new String[]{HTTP_RAW, HTTP_AGG, SEC, DNS}) {
            nodes.append(name).append(" { enabled maxDuration maxPageSize notOlderThan } ");
        }
        try {
            Map<String, Object> zone = this.fetchZone("query { viewer { zones(filter: { zoneTag: \"" + this.zoneId + "\" }) { settings { " + nodes + "} } } }");
            Map<String, Object> settings = CloudflareTransport.object(zone.get("settings"), "settings");
            for (String name : new String[]{HTTP_RAW, HTTP_AGG, SEC, DNS}) {
                Map<String, Object> node = CloudflareTransport.objectOrEmpty(settings.get(name));
                if (node.isEmpty()) continue;
                Limits l = new Limits();
                l.enabled = !Boolean.FALSE.equals(node.get("enabled"));
                l.maxDuration = CloudflareTransport.number(node.get("maxDuration"), l.maxDuration);
                l.notOlderThan = CloudflareTransport.number(node.get("notOlderThan"), l.notOlderThan);
                l.maxPageSize = (int)CloudflareTransport.number(node.get("maxPageSize"), l.maxPageSize);
                result.put(name, l);
                LOG.info("Cloudflare limits for {}: enabled={}, maxDuration={}s, notOlderThan={}s, maxPageSize={}", new Object[]{name, l.enabled, l.maxDuration, l.notOlderThan, l.maxPageSize});
            }
            this.limits = result;
        }
        catch (Exception e) {
            LOG.warn("Unable to read Cloudflare plan limits, using conservative defaults for this poll: {}", new Object[]{CloudflareTransport.concise(e)});
        }
    }

    private Limits limitsFor(String dataset) {
        Limits l = this.limits == null ? null : this.limits.get(dataset);
        return l == null ? new Limits() : l;
    }

    private interface Query {
        String build(Instant from, Instant to, int limit);
    }

    private interface Sink {
        void accept(Map<String, Object> row, Instant from, Instant to);
    }

    /* Reads [cursor, end) page by page. The cursor only moves past data that was really emitted. */
    private void drain(String dataset, Instant cursor, Instant end, String timeKey, Query query, Sink sink, Consumer<Instant> save) throws Exception {
        Limits l = this.limitsFor(dataset);
        Instant oldest = Instant.now().minusSeconds(Math.max(60L, l.notOlderThan - 120L)).truncatedTo(ChronoUnit.SECONDS);
        Instant from = cursor != null ? cursor : end.minusSeconds(this.initialLookback);
        if (from.isBefore(oldest)) {
            from = oldest;
        }
        if (timeKey.equals("datetimeMinute")) {
            from = from.truncatedTo(ChronoUnit.MINUTES);
            end = end.truncatedTo(ChronoUnit.MINUTES);
        }
        int pageSize = Math.max(1, Math.min(this.maxEvents, l.maxPageSize));
        long window = Math.max(60L, l.maxDuration - 1L);
        for (int page = 0; page < MAX_PAGES_PER_POLL && this.running && from.isBefore(end); ++page) {
            Instant to = from.plusSeconds(window);
            if (to.isAfter(end)) {
                to = end;
            }
            List<Map<String, Object>> rows = this.fetchZoneList(query.build(from, to, pageSize), dataset);
            Instant next = to;
            if (rows.size() >= pageSize) {
                Instant last = CloudflareTransport.rowTime(rows.get(rows.size() - 1), timeKey);
                if (last != null && last.isAfter(from)) {
                    /* the last second/minute may be cut off: skip it now and read it again */
                    next = last;
                } else {
                    next = from.plusSeconds(timeKey.equals("datetimeMinute") ? 60L : 1L);
                    LOG.warn("Cloudflare {} has more than {} rows at {}; the excess cannot be read.", new Object[]{dataset, pageSize, from});
                }
            }
            for (Map<String, Object> row : rows) {
                Instant time = CloudflareTransport.rowTime(row, timeKey);
                if (next.isBefore(to) && time != null && !time.isBefore(next)) continue;
                sink.accept(row, from, to);
            }
            from = next;
            save.accept(from);
        }
    }

    private static Instant rowTime(Map<String, Object> row, String timeKey) {
        Object value = row.get(timeKey);
        if (value == null) {
            value = CloudflareTransport.objectOrEmpty(row.get("dimensions")).get(timeKey);
        }
        try {
            return value == null ? null : Instant.parse(String.valueOf(value));
        }
        catch (RuntimeException e) {
            return null;
        }
    }

    /* Only real schema/permission errors may downgrade the query profile. */
    private static boolean schemaError(GraphQlException e) {
        String m = String.valueOf(e.getMessage()).toLowerCase(Locale.ROOT);
        return m.contains("unknown field") || m.contains("unknown arg") || m.contains("cannot query field") || m.contains("does not have access") || m.contains("unknown enum");
    }

    private void pollHttp(Instant end) throws Exception {
        if (this.httpQueryProfile < 2 && !this.limitsFor(HTTP_RAW).enabled) {
            this.httpQueryProfile = 2;
        }
        while (true) {
            int profile = this.httpQueryProfile;
            try {
                if (profile < 2) {
                    String name = profile == 0 ? "rich" : "basic";
                    this.drain(HTTP_RAW, this.httpCursor, end, "datetime", profile == 0 ? this::httpRawRichQuery : this::httpRawBasicQuery, (row, from, to) -> this.emitHttpRaw(row, to, name), c -> this.httpCursor = c);
                } else if (this.limitsFor(HTTP_AGG).enabled) {
                    String name = profile == 2 ? "rich" : "basic";
                    this.drain(HTTP_AGG, this.httpCursor, end, "datetimeMinute", profile == 2 ? this::httpAggregateRichQuery : this::httpAggregateBasicQuery, (row, from, to) -> this.emitHttpAggregate(row, from, to, name), c -> this.httpCursor = c);
                }
                return;
            }
            catch (GraphQlException e) {
                if (profile >= 3 || !CloudflareTransport.schemaError(e)) {
                    throw e;
                }
                LOG.info("Cloudflare rejected HTTP query profile {}, trying a simpler one: {}", new Object[]{profile, e.getMessage()});
                this.httpQueryProfile = profile + 1;
            }
        }
    }

    private void emitHttpRaw(Map<String, Object> map, Instant end, String profile) {
        String time = CloudflareTransport.string(map.get("datetime"));
        LinkedHashMap<String, Object> event = this.baseEvent("http_request", HTTP_RAW, time != null ? time : end.toString());
        event.put("cf_sampled", true);
        event.put("cf_aggregated", false);
        event.put("cf_schema_profile", profile);
        this.copyHttpFields(event, map);
        this.emit(event);
    }

    private void emitHttpAggregate(Map<String, Object> map, Instant from, Instant to, String profile) {
        Map<String, Object> d = CloudflareTransport.objectOrEmpty(map.get("dimensions"));
        String minute = CloudflareTransport.string(d.get("datetimeMinute"));
        LinkedHashMap<String, Object> event = this.baseEvent("http_aggregate", HTTP_AGG, minute != null ? minute : to.toString());
        event.put("cf_sampled", true);
        event.put("cf_aggregated", true);
        event.put("cf_schema_profile", profile);
        event.put("cf_window_start", from.toString());
        event.put("cf_window_end", to.toString());
        CloudflareTransport.put(event, "cf_request_count", map.get("count"));
        CloudflareTransport.put(event, "cf_response_bytes", CloudflareTransport.objectOrEmpty(map.get("sum")).get("edgeResponseBytes"));
        CloudflareTransport.put(event, "cf_sample_interval", CloudflareTransport.objectOrEmpty(map.get("avg")).get("sampleInterval"));
        CloudflareTransport.put(event, "cf_hostname", d.get("clientRequestHTTPHost"));
        CloudflareTransport.put(event, "cf_path", d.get("clientRequestPath"));
        CloudflareTransport.put(event, "cf_method", d.get("clientRequestHTTPMethodName"));
        CloudflareTransport.put(event, "cf_status", d.get("edgeResponseStatus"));
        CloudflareTransport.put(event, "cf_country", d.get("clientCountryName"));
        CloudflareTransport.put(event, "cf_client_ip", d.get("clientIP"));
        CloudflareTransport.put(event, "cf_user_agent", d.get("userAgent"));
        CloudflareTransport.put(event, "cf_datetime_minute", minute);
        this.emit(event);
    }

    private void copyHttpFields(Map<String, Object> event, Map<String, Object> row) {
        CloudflareTransport.put(event, "cf_client_ip", row.get("clientIP"));
        CloudflareTransport.put(event, "cf_country", row.get("clientCountryName"));
        CloudflareTransport.put(event, "cf_asn", row.get("clientAsn"));
        CloudflareTransport.put(event, "cf_asn_description", row.get("clientASNDescription"));
        CloudflareTransport.put(event, "cf_hostname", row.get("clientRequestHTTPHost"));
        CloudflareTransport.put(event, "cf_method", row.get("clientRequestHTTPMethodName"));
        CloudflareTransport.put(event, "cf_http_protocol", row.get("clientRequestHTTPProtocol"));
        CloudflareTransport.put(event, "cf_path", row.get("clientRequestPath"));
        CloudflareTransport.put(event, "cf_query", row.get("clientRequestQuery"));
        CloudflareTransport.put(event, "cf_referer", row.get("clientRequestReferer"));
        CloudflareTransport.put(event, "cf_scheme", row.get("clientRequestScheme"));
        CloudflareTransport.put(event, "cf_status", row.get("edgeResponseStatus"));
        CloudflareTransport.put(event, "cf_origin_status", row.get("originResponseStatus"));
        CloudflareTransport.put(event, "cf_cache_status", row.get("cacheStatus"));
        CloudflareTransport.put(event, "cf_user_agent", row.get("userAgent"));
        CloudflareTransport.put(event, "cf_security_action", row.get("securityAction"));
        CloudflareTransport.put(event, "cf_security_source", row.get("securitySource"));
        CloudflareTransport.put(event, "cf_ray_id", row.get("rayName"));
        CloudflareTransport.put(event, "cf_colo", row.get("coloCode"));
        CloudflareTransport.put(event, "cf_tls_protocol", row.get("clientSSLProtocol"));
        CloudflareTransport.preserveUnknownScalars(event, row);
    }

    private void pollSecurity(Instant end) throws Exception {
        if (!this.limitsFor(SEC).enabled) {
            return;
        }
        try {
            this.drain(SEC, this.securityCursor, end, "datetime", this.securityQueryProfile == 0 ? this::securityRichQuery : this::securityBasicQuery, (row, from, to) -> this.emitSecurity(row, to), c -> this.securityCursor = c);
        }
        catch (GraphQlException e) {
            if (this.securityQueryProfile != 0 || !CloudflareTransport.schemaError(e)) {
                throw e;
            }
            LOG.info("Cloudflare rejected extended security fields, using the basic schema: {}", new Object[]{e.getMessage()});
            this.securityQueryProfile = 1;
            this.pollSecurity(end);
        }
    }

    private void emitSecurity(Map<String, Object> map, Instant end) {
        String time = CloudflareTransport.string(map.get("datetime"));
        LinkedHashMap<String, Object> event = this.baseEvent("security_event", SEC, time != null ? time : end.toString());
        event.put("cf_aggregated", false);
        String[][] fields = {{"cf_security_action", "action"}, {"cf_security_source", "source"}, {"cf_rule_id", "ruleId"}, {"cf_client_ip", "clientIP"}, {"cf_country", "clientCountryName"}, {"cf_asn", "clientAsn"}, {"cf_hostname", "clientRequestHTTPHost"}, {"cf_path", "clientRequestPath"}, {"cf_query", "clientRequestQuery"}, {"cf_user_agent", "userAgent"}, {"cf_ray_id", "rayName"}};
        for (String[] field : fields) {
            CloudflareTransport.put(event, field[0], map.get(field[1]));
        }
        CloudflareTransport.preserveUnknownScalars(event, map);
        this.emit(event);
    }

    private void pollDnsAll(Instant end) throws Exception {
        if (!this.limitsFor(DNS).enabled) {
            return;
        }
        try {
            this.drain(DNS, this.dnsCursor, end, "datetime", this.dnsQueryProfile == 0 ? this::dnsAllRichQuery : this::dnsAllBasicQuery, (row, from, to) -> this.emitDns(row, to), c -> this.dnsCursor = c);
        }
        catch (GraphQlException e) {
            if (this.dnsQueryProfile != 0 || !CloudflareTransport.schemaError(e)) {
                throw e;
            }
            LOG.info("Cloudflare rejected extended DNS fields, using the basic schema: {}", new Object[]{e.getMessage()});
            this.dnsQueryProfile = 1;
            this.pollDnsAll(end);
        }
    }

    private void emitDns(Map<String, Object> map, Instant end) {
        String time = CloudflareTransport.string(map.get("datetime"));
        String code = CloudflareTransport.string(map.get("responseCode"));
        boolean nx = "NXDOMAIN".equalsIgnoreCase(code);
        boolean ok = "NOERROR".equalsIgnoreCase(code);
        LinkedHashMap<String, Object> event = this.baseEvent("dns_query", DNS, time != null ? time : end.toString());
        event.put("cf_sampled", true);
        event.put("cf_aggregated", false);
        event.put("cf_dns_is_nxdomain", nx);
        event.put("cf_dns_is_success", ok);
        event.put("cf_dns_result_class", nx ? "nxdomain" : (ok ? "success" : "other"));
        String[][] fields = {{"cf_dns_query_name", "queryName"}, {"cf_hostname", "queryName"}, {"cf_dns_response_code", "responseCode"}, {"cf_dns_query_type", "queryType"}, {"cf_dns_source_ip", "sourceIP"}, {"cf_dns_destination_ip", "destinationIP"}, {"cf_dns_protocol", "protocol"}, {"cf_dns_ip_version", "ipVersion"}, {"cf_dns_colo", "coloName"}, {"cf_dns_response_cached", "responseCached"}};
        for (String[] field : fields) {
            CloudflareTransport.put(event, field[0], map.get(field[1]));
        }
        CloudflareTransport.preserveUnknownScalars(event, map);
        this.emit(event);
    }

    private List<Map<String, Object>> fetchZoneList(String query, String dataset) throws Exception {
        Map<String, Object> zone = this.fetchZone(query);
        List<Object> rows = CloudflareTransport.array(zone.get(dataset), "data.viewer.zones[0]." + dataset);
        ArrayList<Map<String, Object>> result = new ArrayList<Map<String, Object>>(rows.size());
        for (Object row : rows) {
            if (!(row instanceof Map)) continue;
            result.add(MiniJson.asObject(row));
        }
        return result;
    }

    private void takeQuerySlot() throws IOException {
        Quota q = this.quota;
        synchronized (q) {
            Instant now = Instant.now();
            while (!q.queryTimes.isEmpty() && q.queryTimes.peekFirst().isBefore(now.minus(RATE_WINDOW))) {
                q.queryTimes.pollFirst();
            }
            if (now.isBefore(q.blockedUntil)) {
                throw new IOException("Waiting for Cloudflare rate limit until " + q.blockedUntil);
            }
            if (q.queryTimes.size() >= this.queryBudget) {
                throw new IOException("Query budget of " + this.queryBudget + " per 5 minutes for this token is used up; continuing later");
            }
            q.queryTimes.addLast(now);
        }
    }

    private Map<String, Object> fetchZone(String query) throws Exception {
        this.takeQuerySlot();
        Map<String, Object> response = this.postGraphql(query);
        Map<String, Object> data = CloudflareTransport.object(response.get("data"), "data");
        Map<String, Object> viewer = CloudflareTransport.object(data.get("viewer"), "data.viewer");
        List<Object> zones = CloudflareTransport.array(viewer.get("zones"), "data.viewer.zones");
        if (zones.isEmpty()) {
            throw new IOException("Cloudflare returned no zone for configured Zone ID. Check token scope and Zone ID.");
        }
        return CloudflareTransport.object(zones.get(0), "data.viewer.zones[0]");
    }

    private Map<String, Object> postGraphql(String query) throws Exception {
        List errorList;
        Map<String, Object> json;
        HttpResponse<String> response;
        LinkedHashMap<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("query", query);
        body.put("variables", Map.of());
        HttpRequest request = HttpRequest.newBuilder(GRAPHQL_ENDPOINT).timeout(Duration.ofSeconds(30L)).header("Authorization", "Bearer " + this.apiToken).header("Content-Type", "application/json").header("Accept", "application/json").header("User-Agent", "Graylog-Cloudflare-Input/1.3.0").POST(HttpRequest.BodyPublishers.ofString(MiniJson.stringify(body), StandardCharsets.UTF_8)).build();
        try {
            response = this.httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw e;
        }
        if (response.statusCode() == 429) {
            this.quota.blockedUntil = Instant.now().plus(RATE_WINDOW);
        }
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException("Cloudflare GraphQL HTTP " + response.statusCode() + ": " + CloudflareTransport.abbreviate(response.body(), 500));
        }
        try {
            json = MiniJson.asObject(MiniJson.parse(response.body()));
        }
        catch (RuntimeException e) {
            throw new IOException("Cloudflare returned invalid JSON: " + e.getMessage(), e);
        }
        Object errors = json.get("errors");
        if (errors instanceof List && !(errorList = (List)errors).isEmpty()) {
            ArrayList<String> messages = new ArrayList<String>();
            for (Object e : errorList) {
                Object message;
                if (!(e instanceof Map) || (message = MiniJson.asObject(e).get("message")) == null) continue;
                messages.add(String.valueOf(message));
            }
            String joined = String.join("; ", messages).toLowerCase(Locale.ROOT);
            if (joined.contains("rate limit") || joined.contains("budget") || joined.contains("limit reached")) {
                this.quota.blockedUntil = Instant.now().plus(RATE_WINDOW);
            }
            throw new GraphQlException(messages.isEmpty() ? "Cloudflare GraphQL returned errors" : String.join((CharSequence)"; ", messages));
        }
        return json;
    }

    private String query(String node, String filter, int limit, String order, String fields) {
        return "query { viewer { zones(filter: { zoneTag: \"" + this.zoneId + "\" }) { " + node + "(filter: { " + filter + " }, limit: " + limit + ", orderBy: [" + order + "]) { " + fields + " } } } }";
    }

    private String httpRawRichQuery(Instant from, Instant to, int limit) {
        return this.query(HTTP_RAW, this.timeFilter(from, to) + this.eyeballFilter(), limit, "datetime_ASC", "datetime clientIP clientCountryName clientAsn clientASNDescription clientRequestHTTPHost clientRequestHTTPMethodName clientRequestHTTPProtocol clientRequestPath clientRequestQuery clientRequestReferer clientRequestScheme edgeResponseStatus originResponseStatus cacheStatus userAgent securityAction securitySource rayName coloCode clientSSLProtocol");
    }

    private String httpRawBasicQuery(Instant from, Instant to, int limit) {
        return this.query(HTTP_RAW, this.timeFilter(from, to) + this.eyeballFilter(), limit, "datetime_ASC", "datetime clientIP clientCountryName clientRequestHTTPHost clientRequestHTTPMethodName clientRequestPath edgeResponseStatus userAgent");
    }

    private String httpAggregateRichQuery(Instant from, Instant to, int limit) {
        return this.query(HTTP_AGG, this.timeFilter(from, to) + this.eyeballFilter(), limit, "datetimeMinute_ASC", "count sum { edgeResponseBytes } avg { sampleInterval } dimensions { datetimeMinute clientIP userAgent clientRequestHTTPHost clientRequestHTTPMethodName clientRequestPath edgeResponseStatus clientCountryName }");
    }

    private String httpAggregateBasicQuery(Instant from, Instant to, int limit) {
        return this.query(HTTP_AGG, this.timeFilter(from, to) + this.eyeballFilter(), limit, "datetimeMinute_ASC", "count dimensions { datetimeMinute clientRequestHTTPHost clientRequestPath }");
    }

    private String securityRichQuery(Instant from, Instant to, int limit) {
        return this.query(SEC, this.timeFilter(from, to), limit, "datetime_ASC", "action clientAsn clientCountryName clientIP clientRequestHTTPHost clientRequestPath clientRequestQuery datetime source userAgent ruleId rayName");
    }

    private String securityBasicQuery(Instant from, Instant to, int limit) {
        return this.query(SEC, this.timeFilter(from, to), limit, "datetime_ASC", "action clientAsn clientCountryName clientIP clientRequestPath clientRequestQuery datetime source userAgent");
    }

    private String dnsAllRichQuery(Instant from, Instant to, int limit) {
        return this.query(DNS, this.timeFilter(from, to), limit, "datetime_ASC", "queryName responseCode queryType datetime sourceIP destinationIP protocol ipVersion coloName responseCached");
    }

    private String dnsAllBasicQuery(Instant from, Instant to, int limit) {
        return this.query(DNS, this.timeFilter(from, to), limit, "datetime_ASC", "queryName responseCode queryType datetime");
    }

    private String timeFilter(Instant instant, Instant instant2) {
        return "datetime_geq: \"" + CloudflareTransport.iso(instant) + "\", datetime_lt: \"" + CloudflareTransport.iso(instant2) + "\"";
    }

    private String eyeballFilter() {
        return this.eyeballOnly ? ", requestSource: \"eyeball\"" : "";
    }

    private static String iso(Instant instant) {
        return DateTimeFormatter.ISO_INSTANT.format(instant);
    }

    private LinkedHashMap<String, Object> baseEvent(String string, String string2, String string3) {
        LinkedHashMap<String, Object> payload = new LinkedHashMap<String, Object>();
        payload.put("cf_event_type", string);
        payload.put("cf_dataset", string2);
        payload.put(CK_ZONE_ID, this.zoneId);
        payload.put(CK_SOURCE, this.source);
        payload.put("cf_event_timestamp", string3);
        payload.put("cf_collected_at", Instant.now().toString());
        payload.put("cf_plugin_version", PLUGIN_VERSION);
        return payload;
    }

    private void emit(Map<String, Object> map) {
        try {
            byte[] bytes = MiniJson.stringify(map).getBytes(StandardCharsets.UTF_8);
            this.input.processRawMessage(new RawMessage(bytes));
        }
        catch (RuntimeException e) {
            LOG.warn("Unable to emit Cloudflare event into Graylog: {}", new Object[]{CloudflareTransport.concise(e)});
        }
    }

    private static void preserveUnknownScalars(Map<String, Object> event, Map<String, Object> row) {
        for (Map.Entry<String, Object> entry : row.entrySet()) {
            Object value = entry.getValue();
            if (value == null || value instanceof Map || value instanceof List) continue;
            String key = "cf_raw_" + CloudflareTransport.toSnakeCase(entry.getKey());
            event.putIfAbsent(key, value);
        }
    }

    private static String toSnakeCase(String name) {
        StringBuilder builder = new StringBuilder(name.length() + 8);
        for (int i = 0; i < name.length(); ++i) {
            char c = name.charAt(i);
            if (Character.isUpperCase(c)) {
                if (i > 0) {
                    builder.append('_');
                }
                builder.append(Character.toLowerCase(c));
                continue;
            }
            if (Character.isLetterOrDigit(c)) {
                builder.append(Character.toLowerCase(c));
                continue;
            }
            builder.append('_');
        }
        return builder.toString().replaceAll("_+", "_");
    }

    private static void put(Map<String, Object> map, String string, Object object) {
        if (object != null) {
            map.put(string, object);
        }
    }

    private static long number(Object value, long fallback) {
        return value instanceof Number && ((Number)value).longValue() > 0L ? ((Number)value).longValue() : fallback;
    }

    private static String trim(String string) {
        return string == null ? null : string.trim();
    }

    private static String string(Object object) {
        return object == null ? null : String.valueOf(object);
    }

    private static Map<String, Object> object(Object object, String string) throws IOException {
        if (!(object instanceof Map)) {
            throw new IOException("Expected object at " + string + " in Cloudflare response");
        }
        Map map = (Map)object;
        return map;
    }

    private static Map<String, Object> objectOrEmpty(Object object) {
        if (object instanceof Map) {
            Map map = (Map)object;
            return map;
        }
        return Map.of();
    }

    private static List<Object> array(Object object, String string) throws IOException {
        if (!(object instanceof List)) {
            throw new IOException("Expected array at " + string + " in Cloudflare response");
        }
        List list = (List)object;
        return list;
    }

    private static String concise(Throwable error) {
        String string = error.getMessage();
        return error.getClass().getSimpleName() + (String)(string == null || string.isBlank() ? "" : ": " + string);
    }

    private static String abbreviate(String string, int attempted) {
        if (string == null) {
            return "";
        }
        String string2 = string.replace('\n', ' ').replace('\r', ' ').trim();
        return string2.length() <= attempted ? string2 : string2.substring(0, attempted) + "...";
    }

    public synchronized void stop() {
        this.running = false;
        if (this.executor != null) {
            this.executor.shutdownNow();
            this.executor = null;
        }
        this.apiToken = null;
        this.inputFailureRecorder = null;
        LOG.info("Stopped Cloudflare API input for zone {}", new Object[]{this.zoneId});
    }

    public MetricSet getMetricSet() {
        return null;
    }

    private static final class GraphQlException
    extends IOException {
        private static final long serialVersionUID = 1L;

        private GraphQlException(String string) {
            super(string);
        }
    }

    @ConfigClass
    public static final class Config
    implements Transport.Config {
        public ConfigurationRequest getRequestedConfiguration() {
            ConfigurationRequest configurationRequest = new ConfigurationRequest();
            configurationRequest.addField((ConfigurationField)new TextField(CloudflareTransport.CK_API_TOKEN, "Cloudflare API token", "", "Scoped Cloudflare API token with Zone > Analytics: Read permission and Zone Resources limited to the monitored zone. The value is encrypted by Graylog.", ConfigurationField.Optional.NOT_OPTIONAL, true, new TextField.Attribute[]{TextField.Attribute.IS_PASSWORD, TextField.Attribute.IS_SENSITIVE}));
            configurationRequest.addField((ConfigurationField)new TextField(CloudflareTransport.CK_ZONE_ID, "Cloudflare Zone ID", "", "The 32-character Zone ID shown in the Cloudflare dashboard for the domain.", ConfigurationField.Optional.NOT_OPTIONAL));
            configurationRequest.addField((ConfigurationField)new TextField(CloudflareTransport.CK_SOURCE, "Graylog source", "cloudflare", "Value written to the Graylog source field.", ConfigurationField.Optional.OPTIONAL));
            configurationRequest.addField((ConfigurationField)new NumberField(CloudflareTransport.CK_POLL_INTERVAL, "Polling interval (seconds)", 60, "How often Graylog polls Cloudflare. Values below 30 seconds are clamped to 30 seconds.", ConfigurationField.Optional.OPTIONAL, new NumberField.Attribute[]{NumberField.Attribute.ONLY_POSITIVE}));
            configurationRequest.addField((ConfigurationField)new NumberField(CloudflareTransport.CK_INITIAL_LOOKBACK, "Initial lookback (seconds)", 3600, "How far back the first poll reads after the input starts. Default is 3600 seconds to tolerate analytics ingestion delay; a restart can replay this window.", ConfigurationField.Optional.OPTIONAL, new NumberField.Attribute[]{NumberField.Attribute.ONLY_POSITIVE}));
            configurationRequest.addField((ConfigurationField)new NumberField(CloudflareTransport.CK_API_LAG, "Cloudflare ingestion delay (seconds)", 300, "Delay the end of each query window so recently generated analytics have time to appear in Cloudflare. Default is 300 seconds.", ConfigurationField.Optional.OPTIONAL, new NumberField.Attribute[]{NumberField.Attribute.ONLY_POSITIVE}));
            configurationRequest.addField((ConfigurationField)new NumberField(CloudflareTransport.CK_MAX_EVENTS, "Maximum rows per query (page size)", 10000, "Page size, 1-10000, also capped by the plan limit. Larger results are read in several pages.", ConfigurationField.Optional.OPTIONAL, new NumberField.Attribute[]{NumberField.Attribute.ONLY_POSITIVE}));
            configurationRequest.addField((ConfigurationField)new NumberField("cf_query_budget", "Query budget per 5 minutes (shared by inputs with the same token)", 250, "Cloudflare allows 300 GraphQL queries per 5 minutes. Keep a reserve if the token is used elsewhere.", ConfigurationField.Optional.OPTIONAL, new NumberField.Attribute[]{NumberField.Attribute.ONLY_POSITIVE}));
            configurationRequest.addField((ConfigurationField)new BooleanField(CloudflareTransport.CK_HTTP, "HTTP sampled request analytics", true, "Read httpRequestsAdaptive. If unavailable for the zone/schema, the plugin automatically falls back to httpRequestsAdaptiveGroups."));
            configurationRequest.addField((ConfigurationField)new BooleanField(CloudflareTransport.CK_SECURITY, "Security / firewall events", true, "Read firewallEventsAdaptive (Cloudflare Security Events)."));
            configurationRequest.addField((ConfigurationField)new BooleanField(CloudflareTransport.CK_DNS_NXDOMAIN, "All DNS query analytics", false, "Read individual DNS queries exposed by dnsAnalyticsAdaptive, including successful and failed A, AAAA, CNAME, MX, TXT, SRV, CAA and other query types. Existing 1.0.0 inputs keep using the same stored setting key for seamless upgrade."));
            configurationRequest.addField((ConfigurationField)new BooleanField(CloudflareTransport.CK_EYEBALL_ONLY, "Only direct client HTTP requests", true, "Apply requestSource=eyeball to HTTP analytics so Cloudflare-generated subrequests are excluded."));
            return configurationRequest;
        }
    }

    @FactoryClass
    public static interface Factory
    extends Transport.Factory<CloudflareTransport> {
        public CloudflareTransport create(Configuration configuration);

        public Config getConfig();
    }
}

