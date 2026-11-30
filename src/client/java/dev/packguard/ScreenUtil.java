package dev.packguard;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.Screen;

/** Finds the "current screen" getter/setter by reflection, so it survives API moves between versions. */
public final class ScreenUtil {
    private ScreenUtil() {}

    private static List<Object> targets(Minecraft mc) {
        List<Object> list = new ArrayList<>();
        list.add(mc);
        for (Field f : Minecraft.class.getDeclaredFields()) {
            if (Modifier.isStatic(f.getModifiers())) continue;
            if (!f.getType().getName().startsWith("net.minecraft.client.gui.")) continue;
            try {
                f.setAccessible(true);
                Object o = f.get(mc);
                if (o != null) list.add(o);
            } catch (Throwable ignored) {}
        }
        return list;
    }

    public static Screen get(Minecraft mc) {
        for (Object o : targets(mc)) {
            for (Method m : o.getClass().getMethods()) {
                if (m.getParameterCount() == 0 && m.getReturnType() == Screen.class
                        && !Modifier.isStatic(m.getModifiers())) {
                    try { return (Screen) m.invoke(o); } catch (Throwable ignored) {}
                }
            }
            for (Class<?> c = o.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
                for (Field f : c.getDeclaredFields()) {
                    if (f.getType() == Screen.class && !Modifier.isStatic(f.getModifiers())) {
                        try { f.setAccessible(true); return (Screen) f.get(o); } catch (Throwable ignored) {}
                    }
                }
            }
        }
        return null;
    }

    public static void set(Minecraft mc, Screen screen) {
        Method fallback = null;
        Object fallbackOwner = null;
        for (Object o : targets(mc)) {
            for (Class<?> c = o.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
                for (Method m : c.getDeclaredMethods()) {
                    if (m.getParameterCount() != 1 || m.getParameterTypes()[0] != Screen.class
                            || Modifier.isStatic(m.getModifiers()) || m.getReturnType() != void.class) continue;
                    if (m.getName().equals("setScreen")) {
                        try { m.setAccessible(true); m.invoke(o, screen); return; } catch (Throwable ignored) {}
                    } else if (fallback == null && m.getName().toLowerCase().contains("screen")) {
                        fallback = m; fallbackOwner = o;
                    }
                }
            }
        }
        if (fallback != null) {
            try { fallback.setAccessible(true); fallback.invoke(fallbackOwner, screen); } catch (Throwable ignored) {}
        }
    }
}
