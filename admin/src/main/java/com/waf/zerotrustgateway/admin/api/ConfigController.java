package com.waf.zerotrustgateway.admin.api;

import com.waf.zerotrustgateway.admin.audit.AuditService;
import com.waf.zerotrustgateway.admin.liveconfig.ConfigService;
import com.waf.zerotrustgateway.admin.security.AdminSession;
import com.waf.zerotrustgateway.admin.security.ClientIp;
import com.waf.zerotrustgateway.admin.security.Role;
import com.waf.zerotrustgateway.core.config.LiveConfig;
import com.waf.zerotrustgateway.core.net.CidrBlock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/** The live WAF config: read (VIEWER), publish and roll back (OPERATOR), and quick IP-list edits. */
@RestController
@RequestMapping("/api")
public class ConfigController {

    private final ConfigService configs;
    private final AuditService audit;
    private final ClientIp clientIp;

    public ConfigController(ConfigService configs, AuditService audit, ClientIp clientIp) {
        this.configs = configs;
        this.audit = audit;
        this.clientIp = clientIp;
    }

    public record PublishRequest(@Nullable LiveConfig config, long baseVersion, @Nullable String comment) {
    }

    public record IpEntryRequest(@Nullable String cidr, @Nullable String note, @Nullable String expiresAt) {
    }

    @GetMapping("/config")
    public Mono<LiveConfig> current(ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        return configs.current();
    }

    @GetMapping("/config/history")
    public Mono<List<ConfigService.Version>> history(@RequestParam(defaultValue = "50") int limit,
            ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        return configs.history(Math.max(1, Math.min(limit, 500)));
    }

    @GetMapping("/config/versions/{version}")
    public Mono<LiveConfig> version(@PathVariable long version, ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        return configs.version(version);
    }

    @PutMapping("/config")
    public Mono<LiveConfig> publish(@RequestBody PublishRequest body, ServerWebExchange exchange) {
        AdminSession me = Auth.require(exchange, Role.OPERATOR);
        if (body.config() == null) {
            return Mono.error(ApiException.badRequest("config is required"));
        }
        return configs.publish(body.config(), body.baseVersion(), me.username(), trim(body.comment()))
                .flatMap(c -> audit.record(me.username(), clientIp.of(exchange), "CONFIG_PUBLISHED",
                        "version " + c.version(), body.comment() == null ? null : Map.of("comment", body.comment()))
                        .thenReturn(c));
    }

    @PostMapping("/config/rollback/{version}")
    public Mono<LiveConfig> rollback(@PathVariable long version, ServerWebExchange exchange) {
        AdminSession me = Auth.require(exchange, Role.OPERATOR);
        return configs.version(version)
                .flatMap(old -> configs.update(cur -> old, me.username(), "Rollback to version " + version))
                .flatMap(c -> audit.record(me.username(), clientIp.of(exchange), "CONFIG_ROLLBACK",
                        "version " + version, Map.of("newVersion", c.version())).thenReturn(c));
    }

    @PostMapping("/ip-lists/{list}")
    public Mono<LiveConfig> addIp(@PathVariable String list, @RequestBody IpEntryRequest body,
            ServerWebExchange exchange) {
        AdminSession me = Auth.require(exchange, Role.OPERATOR);
        boolean allow = listName(list);
        String cidr = body.cidr() == null ? "" : body.cidr().strip();
        try {
            CidrBlock.parse(cidr);
        } catch (IllegalArgumentException e) {
            return Mono.error(ApiException.badRequest(e.getMessage()));
        }
        LiveConfig.IpEntry entry = new LiveConfig.IpEntry(cidr, trim(body.note()), trim(body.expiresAt()), me.username());
        return configs.update(cur -> withList(cur, allow, add(allow ? cur.allowList() : cur.denyList(), entry)),
                        me.username(), (allow ? "Allow " : "Deny ") + cidr)
                .flatMap(c -> audit.record(me.username(), clientIp.of(exchange), allow ? "IP_ALLOWED" : "IP_DENIED",
                        cidr, body.note() == null ? null : Map.of("note", body.note())).thenReturn(c));
    }

    @DeleteMapping("/ip-lists/{list}")
    public Mono<LiveConfig> removeIp(@PathVariable String list, @RequestParam String cidr, ServerWebExchange exchange) {
        AdminSession me = Auth.require(exchange, Role.OPERATOR);
        boolean allow = listName(list);
        return configs.update(cur -> {
                    List<LiveConfig.IpEntry> entries = new ArrayList<>(allow ? orEmpty(cur.allowList()) : orEmpty(cur.denyList()));
                    entries.removeIf(e -> e.cidr().equalsIgnoreCase(cidr.strip()));
                    return withList(cur, allow, entries);
                }, me.username(), "Remove " + cidr + " from " + list + " list")
                .flatMap(c -> audit.record(me.username(), clientIp.of(exchange), "IP_LIST_REMOVED", list + ":" + cidr,
                        null).thenReturn(c));
    }

    private static boolean listName(String list) {
        if (list.equals("allow")) {
            return true;
        }
        if (list.equals("deny")) {
            return false;
        }
        throw ApiException.notFound("List must be 'allow' or 'deny'");
    }

    private static List<LiveConfig.IpEntry> add(@Nullable List<LiveConfig.IpEntry> current, LiveConfig.IpEntry entry) {
        List<LiveConfig.IpEntry> entries = new ArrayList<>(orEmpty(current));
        entries.removeIf(e -> e.cidr().equalsIgnoreCase(entry.cidr()));
        entries.add(entry);
        return entries;
    }

    private static List<LiveConfig.IpEntry> orEmpty(@Nullable List<LiveConfig.IpEntry> list) {
        return list == null ? List.of() : list;
    }

    static LiveConfig withList(LiveConfig c, boolean allow, List<LiveConfig.IpEntry> entries) {
        return new LiveConfig(c.version(), c.updatedAt(), c.updatedBy(), c.mode(), c.paranoiaLevel(),
                c.anomalyThreshold(), c.maxBodyBytes(), c.routes(), c.exclusions(), c.disabledRuleIds(),
                c.customRules(), c.rateLimits(), c.autoBan(), allow ? entries : c.allowList(),
                allow ? c.denyList() : entries, c.geo(), c.reputation(), c.bot(), c.response());
    }

    private static @Nullable String trim(@Nullable String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }
}
