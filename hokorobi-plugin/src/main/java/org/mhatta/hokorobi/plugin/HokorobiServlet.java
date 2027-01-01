package org.mhatta.hokorobi.plugin;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import net.i2p.I2PAppContext;
import net.i2p.app.ClientApp;
import net.i2p.app.ClientAppManager;
import net.i2p.app.ClientAppState;

/**
 * The page at /hokorobi/ in the router console.  A GET changes nothing; what
 * a button does needs the number that only the page has, so that no other
 * site can press it.
 */
public final class HokorobiServlet extends HttpServlet {
    private static final long serialVersionUID = 1L;
    private static final int REFRESH_SECONDS = 5;

    private final String nonce = new BigInteger(128, new SecureRandom()).toString(16);
    private transient Path configDir;
    private transient Checker checker;
    private transient App app;

    /**
     * By this name the console finds the plugin when it is stopped.  Without,
     * a check would go on: the console of I2P 2.14.1 does not always end a
     * servlet, and may even show its page again.  So the checker stays usable.
     */
    private static final class App implements ClientApp {
        private final ClientAppManager manager;
        private final Checker checker;

        App(ClientAppManager manager, Checker checker) {
            this.manager = manager;
            this.checker = checker;
        }

        @Override
        public void startup() {
            manager.register(this);
        }

        @Override
        public void shutdown(String[] args) {
            manager.unregister(this);
            checker.stop();
        }

        @Override
        public ClientAppState getState() {
            return ClientAppState.RUNNING;
        }

        @Override
        public String getName() {
            return "hokorobi";
        }

        @Override
        public String getDisplayName() {
            return "Hokorobi";
        }
    }

    @Override
    public void init() {
        final I2PAppContext context = I2PAppContext.getGlobalContext();
        configDir = context.getConfigDir().toPath().toAbsolutePath();
        checker = new Checker(configDir.resolve("plugins").resolve("hokorobi").resolve("reports"), Path.of("/"), configDir,
                () -> Addresses.known(context::getProperty), RouterWay::new);
        if (context.clientAppManager() != null) {
            app = new App(context.clientAppManager(), checker);
            app.startup();
        }
    }

    @Override
    public void destroy() {
        if (app != null) {
            app.shutdown(null);
        }
        checker.close();
    }

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        headers(response);
        response.setContentType("text/html; charset=UTF-8");
        if (checker.isBusy()) {
            response.setIntHeader("Refresh", REFRESH_SECONDS);
        }
        final List<String> problems = new ArrayList<>();
        final List<Site> sites = Site.all(configDir, problems);
        response.getWriter().write(Page.of(request.getContextPath() + "/", sites, problems, checker, nonce, version()));
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        headers(response);
        final String n = String.valueOf(request.getParameter("nonce"));
        if (!MessageDigest.isEqual(n.getBytes(StandardCharsets.UTF_8), nonce.getBytes(StandardCharsets.UTF_8))) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN, "The page is from before the plugin was started: load it again");
            return;
        }
        final String site = request.getParameter("site");
        switch (String.valueOf(request.getParameter("action"))) {
            // The list is read again: a request can only name a site that is in it
            case "check" -> Site.all(configDir, new ArrayList<>()).stream().filter(s -> s.key().equals(site)).forEach(checker::check);
            case "all" -> Site.all(configDir, new ArrayList<>()).forEach(checker::check);
            case "audit" -> {
                if (Checker.canAudit()) {
                    checker.audit();
                }
            }
            case "stop" -> checker.stop();
            default -> {
                response.sendError(HttpServletResponse.SC_BAD_REQUEST);
                return;
            }
        }
        // So that loading the page again does not press the button again
        response.setStatus(HttpServletResponse.SC_SEE_OTHER);
        response.setHeader("Location", request.getContextPath() + "/");
    }

    private static void headers(HttpServletResponse response) {
        response.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'");
        response.setHeader("X-Frame-Options", "SAMEORIGIN");
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Cache-Control", "no-store");
    }

    private static String version() {
        final String v = HokorobiServlet.class.getPackage().getImplementationVersion();
        return v == null ? "" : v;
    }
}
