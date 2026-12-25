package org.mhatta.hokorobi.audit;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Stream;

import org.mhatta.hokorobi.Text;

/**
 * A setting of Apache or nginx, or a block of them.
 *
 * @param name     in small letters
 * @param written  as it stands in the file
 * @param children what is in the block
 * @param file     where it stands
 */
record Directive(String name, String written, List<String> args, List<Directive> children, String file) {
    Directive(String name, List<String> args, String file) {
        this(Text.lower(name), name, List.copyOf(args), new ArrayList<>(), file);
    }

    boolean is(String... names) {
        return List.of(names).contains(name);
    }

    String arg(int i) {
        return i < args.size() ? args.get(i) : "";
    }

    Stream<Directive> children(String... names) {
        return children.stream().filter(d -> d.is(names));
    }

    /** This one and all in it. */
    void walk(Consumer<Directive> c) {
        c.accept(this);
        children.forEach(d -> d.walk(c));
    }

    List<Directive> all(String... names) {
        final List<Directive> l = new ArrayList<>();
        walk(d -> {
            if (d.is(names)) {
                l.add(d);
            }
        });
        return l;
    }

    String text() {
        return (written + " " + String.join(" ", args)).strip();
    }
}
