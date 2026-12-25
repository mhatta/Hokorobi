package org.mhatta.hokorobi.audit;

import java.util.ArrayList;
import java.util.List;

/** The programs that are running, from {@code /proc}. */
final class Processes {
    record Process(String program, List<String> args, int uid) {
        /**
         * Whether root started it.  Anyone can give a program any name, and
         * settings of their own.  Unknown counts as root: no one can hide it.
         */
        boolean isRoots() {
            return uid <= 0;
        }

        /** What follows one of these options, or null. */
        String after(String... options) {
            for (int i = 0; i + 1 < args.size(); i++) {
                if (List.of(options).contains(args.get(i))) {
                    return args.get(i + 1);
                }
            }
            return null;
        }
    }

    private final List<Process> all = new ArrayList<>();
    private boolean complete;

    Processes(Machine machine) {
        for (String pid : machine.list("/proc")) {
            if (!pid.matches("\\d+")) {
                continue;
            }
            // It may have ended, and other users' may be hidden
            final String line = machine.readQuietly("/proc/" + pid + "/cmdline");
            if (line == null || line.isEmpty()) {
                continue;
            }
            // "sshd: /usr/sbin/sshd -D [listener] ..." is one word with spaces
            final String[] w = line.split(line.indexOf('\0') == line.length() - 1 || line.indexOf('\0') < 0 ? "[\0 ]" : "\0");
            if (w.length == 0) {
                continue;
            }
            complete |= pid.equals("1");
            int uid = -1;
            final String status = machine.readQuietly("/proc/" + pid + "/status");
            for (String s : status == null ? new String[0] : status.split("\n")) {
                if (s.matches("Uid:\\s+\\d+.*")) {
                    uid = Integer.parseInt(s.split("\\s+")[1]);
                }
            }
            all.add(new Process(w[0].replaceFirst(".*/", "").replaceFirst(":$", ""), List.of(w), uid));
        }
    }

    /** Whether one of these programs runs, or it cannot be told: where the first process is hidden, others may be. */
    boolean mayRun(String... programs) {
        return !complete || all.stream().anyMatch(p -> List.of(programs).contains(p.program()));
    }

    List<Process> named(String program) {
        return all.stream().filter(p -> p.program().equals(program)).toList();
    }

    /** Those that were started with a word that ends like this, as scripts are. */
    List<Process> withArgument(String name) {
        return all.stream().filter(p -> p.args().stream().limit(4)
                .anyMatch(a -> a.replaceFirst(".*/", "").replaceFirst("\\.py$", "").equals(name))).toList();
    }
}
