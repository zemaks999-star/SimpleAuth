package me.simpleauth;

import io.papermc.paper.event.player.AsyncChatEvent;
import net.kyori.adventure.bossbar.BossBar;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.title.Title;
import org.bukkit.Bukkit;
import org.bukkit.Sound;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.*;
import org.bukkit.event.block.*;
import org.bukkit.event.entity.*;
import org.bukkit.event.inventory.*;
import org.bukkit.event.player.*;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.potion.PotionEffect;
import org.bukkit.potion.PotionEffectType;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.*;

public final class AuthPlugin extends JavaPlugin implements Listener {

    private static final class Session {
        BossBar bar;
        int left;
        boolean busy; // идёт проверка пароля
    }

    private final Map<UUID, Session> waiting = new HashMap<>();
    private final Map<UUID, Integer> attempts = new HashMap<>();
    private File file;
    private YamlConfiguration users;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        file = new File(getDataFolder(), "users.yml");
        users = YamlConfiguration.loadConfiguration(file);
        getServer().getPluginManager().registerEvents(this, this);
        Bukkit.getScheduler().runTaskTimer(this, this::tick, 20L, 20L);
        Bukkit.getOnlinePlayers().forEach(this::enter);
    }

    @Override
    public void onDisable() {
        Bukkit.getOnlinePlayers().forEach(this::unlock);
    }

    // ---------- Оформление ----------

    private static Component mm(String s) {
        return MiniMessage.miniMessage().deserialize(s);
    }

    private void msg(Player p, String s) {
        p.sendMessage(mm("<dark_gray>[<gradient:#8e7dff:#4fd1ff>Auth</gradient>]</dark_gray> " + s));
    }

    private void title(Player p, String main, String sub, int seconds) {
        p.showTitle(Title.title(mm(main), mm(sub), Title.Times.times(
                Duration.ofMillis(300), Duration.ofSeconds(seconds), Duration.ofMillis(500))));
    }

    private boolean registered(Player p) {
        return users.contains(key(p) + ".hash");
    }

    private static String key(Player p) {
        return p.getName().toLowerCase(Locale.ROOT);
    }

    private String hint(Player p) {
        return registered(p)
                ? "<yellow>/login <пароль>"
                : "<yellow>/register <пароль> <пароль>";
    }

    // ---------- Блокировка ----------

    private void lock(Player p) {
        Session s = new Session();
        s.left = Math.max(10, getConfig().getInt("timeout"));
        s.bar = BossBar.bossBar(Component.empty(), 1f, BossBar.Color.PURPLE, BossBar.Overlay.PROGRESS);
        waiting.put(p.getUniqueId(), s);
        p.showBossBar(s.bar);
        p.addPotionEffect(new PotionEffect(PotionEffectType.BLINDNESS,
                PotionEffect.INFINITE_DURATION, 0, false, false));
        title(p, "<gradient:#8e7dff:#4fd1ff><bold>Добро пожаловать</bold></gradient>", hint(p), 5);
        msg(p, "<gray>Введите " + hint(p));
    }

    private static String ip(Player p) {
        var address = p.getAddress();
        return address == null ? null : address.getAddress().getHostAddress();
    }

    // Пускаем без пароля, только если тот же IP и сессия не истекла
    private void enter(Player p) {
        String ip = ip(p);
        if (registered(p) && ip != null
                && ip.equals(users.getString(key(p) + ".ip"))
                && System.currentTimeMillis() < users.getLong(key(p) + ".until")) {
            msg(p, "<green>С возвращением! <gray>Вход выполнен автоматически");
        } else {
            lock(p);
        }
    }

    private void remember(Player p) {
        long hours = getConfig().getInt("session-hours");
        users.set(key(p) + ".ip", ip(p));
        users.set(key(p) + ".until", System.currentTimeMillis() + hours * 3_600_000L);
        try {
            users.save(file);
        } catch (IOException ex) {
            getLogger().severe("Не удалось сохранить users.yml: " + ex.getMessage());
        }
    }

    private void unlock(Player p) {
        Session s = waiting.remove(p.getUniqueId());
        if (s == null) return;
        p.hideBossBar(s.bar);
        p.removePotionEffect(PotionEffectType.BLINDNESS);
    }

    private void tick() {
        for (Player p : Bukkit.getOnlinePlayers()) {
            Session s = waiting.get(p.getUniqueId());
            if (s == null) continue;
            if (--s.left <= 0) {
                p.kick(mm("<red>Время на вход истекло"));
                continue;
            }
            float max = Math.max(10, getConfig().getInt("timeout"));
            s.bar.progress(Math.min(1f, s.left / max));
            s.bar.name(mm(hint(p) + " <gray>• <white>" + s.left + " сек."));
            p.sendActionBar(mm("<gray>Авторизуйтесь, чтобы играть"));
        }
    }

    private void success(Player p, String text) {
        unlock(p);
        remember(p);
        attempts.remove(p.getUniqueId());
        title(p, "<green><bold>✔ Успешно", "<gray>" + text, 2);
        p.playSound(p.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1f, 1.2f);
    }

    // ---------- Команды ----------
    // Перехватываем до выполнения, чтобы пароли не попадали в лог консоли.

    @EventHandler(priority = EventPriority.LOWEST)
    public void onCommand(PlayerCommandPreprocessEvent e) {
        String[] a = e.getMessage().trim().split("\\s+");
        String cmd = a[0].substring(1).toLowerCase(Locale.ROOT).replace("simpleauth:", "");
        Player p = e.getPlayer();
        Session s = waiting.get(p.getUniqueId());
        boolean ours = cmd.equals("login") || cmd.equals("register") || cmd.equals("changepassword");
        if (!ours) {
            if (s != null) {
                e.setCancelled(true);
                msg(p, "<red>Сначала войдите: " + hint(p));
            }
            return;
        }
        e.setCancelled(true);
        int min = getConfig().getInt("min-password-length");

        if (cmd.equals("register")) {
            if (s == null || registered(p)) msg(p, "<red>Вы уже зарегистрированы");
            else if (a.length != 3) msg(p, "<gray>Используйте " + hint(p));
            else if (!a[1].equals(a[2])) msg(p, "<red>Пароли не совпадают");
            else if (a[1].length() < min) msg(p, "<red>Минимум символов: " + min);
            else save(p, s, a[1], "Аккаунт создан");
        } else if (cmd.equals("login")) {
            if (s == null) msg(p, "<gray>Вы уже вошли");
            else if (!registered(p)) msg(p, "<gray>Сначала " + hint(p));
            else if (a.length != 2) msg(p, "<gray>Используйте " + hint(p));
            else check(p, s, a[1], () -> success(p, "Приятной игры!"));
        } else {
            if (s != null) msg(p, "<red>Сначала войдите");
            else if (a.length != 3) msg(p, "<gray>/changepassword <старый> <новый>");
            else if (a[2].length() < min) msg(p, "<red>Минимум символов: " + min);
            else {
                Session temp = new Session();
                check(p, temp, a[1], () -> save(p, temp, a[2], "Пароль изменён"));
            }
        }
    }

    private void save(Player p, Session s, String password, String done) {
        if (s.busy && waiting.containsValue(s)) return;
        s.busy = true;
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        String path = key(p);
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            byte[] hash = hash(password, salt);
            Bukkit.getScheduler().runTask(this, () -> {
                users.set(path + ".salt", Base64.getEncoder().encodeToString(salt));
                users.set(path + ".hash", Base64.getEncoder().encodeToString(hash));
                try {
                    users.save(file);
                } catch (IOException ex) {
                    getLogger().severe("Не удалось сохранить users.yml: " + ex.getMessage());
                }
                if (p.isOnline()) success(p, done);
            });
        });
    }

    private void check(Player p, Session s, String password, Runnable ok) {
        if (s.busy) return;
        s.busy = true;
        byte[] salt = Base64.getDecoder().decode(users.getString(key(p) + ".salt"));
        byte[] expected = Base64.getDecoder().decode(users.getString(key(p) + ".hash"));
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            boolean match = MessageDigest.isEqual(expected, hash(password, salt));
            Bukkit.getScheduler().runTask(this, () -> {
                s.busy = false;
                if (!p.isOnline()) return;
                if (match) {
                    ok.run();
                    return;
                }
                int n = attempts.merge(p.getUniqueId(), 1, Integer::sum);
                p.playSound(p.getLocation(), Sound.ENTITY_VILLAGER_NO, 1f, 1f);
                if (n >= getConfig().getInt("max-attempts")) {
                    attempts.remove(p.getUniqueId());
                    p.kick(mm("<red>Слишком много неверных попыток"));
                } else {
                    msg(p, "<red>Неверный пароль");
                }
            });
        });
    }

    private static byte[] hash(String password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 210_000, 256);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    // ---------- События ----------

    @EventHandler
    public void onPreLogin(AsyncPlayerPreLoginEvent e) {
        // не даём выкинуть игрока, зайдя под его ником
        for (Player p : Bukkit.getOnlinePlayers()) {
            if (p.getName().equalsIgnoreCase(e.getName())) {
                e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, mm("<red>Этот ник уже на сервере"));
            }
        }
    }

    @EventHandler
    public void onJoin(PlayerJoinEvent e) {
        enter(e.getPlayer());
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent e) {
        unlock(e.getPlayer());
    }

    private void block(Cancellable e, Object who) {
        if (who instanceof Player p && waiting.containsKey(p.getUniqueId())) e.setCancelled(true);
    }

    @EventHandler
    public void onMove(PlayerMoveEvent e) {
        if (waiting.containsKey(e.getPlayer().getUniqueId()) && e.hasChangedPosition()) e.setCancelled(true);
    }

    @EventHandler public void on(AsyncChatEvent e) {
        // waiting не потокобезопасен, а чат асинхронный
        Player p = e.getPlayer();
        try {
            if (Bukkit.getScheduler().callSyncMethod(this, () -> waiting.containsKey(p.getUniqueId())).get()) {
                e.setCancelled(true);
            }
        } catch (Exception ex) {
            e.setCancelled(true);
        }
    }
    @EventHandler public void on(PlayerInteractEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void on(PlayerInteractEntityEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void on(PlayerDropItemEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void on(PlayerSwapHandItemsEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void on(BlockBreakEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void on(BlockPlaceEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void on(InventoryOpenEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void on(InventoryClickEvent e) { block(e, e.getWhoClicked()); }
    @EventHandler public void on(EntityPickupItemEvent e) { block(e, e.getEntity()); }
    @EventHandler public void on(EntityDamageEvent e) { block(e, e.getEntity()); }
    @EventHandler public void on(EntityDamageByEntityEvent e) { block(e, e.getDamager()); }
    @EventHandler public void on(EntityTargetLivingEntityEvent e) { block(e, e.getTarget()); }
}
