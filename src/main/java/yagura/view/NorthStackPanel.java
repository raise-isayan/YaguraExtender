package yagura.view;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import javax.swing.JPanel;

/**
 * Stacks a tool bar under the component that already occupies
 * BorderLayout.NORTH.
 *
 * On macOS Burp Suite places its own title bar (window buttons, search box) at
 * NORTH of the content pane. BorderLayout keeps only one component per region,
 * so adding a tool bar directly to NORTH would overlap that title bar.
 *
 * @author isayan
 */
public class NorthStackPanel extends JPanel {

    private final Component header;

    private NorthStackPanel(Component header, Component toolBar) {
        super(new BorderLayout());
        this.header = header;
        setOpaque(false);
        add(header, BorderLayout.CENTER);
        add(toolBar, BorderLayout.SOUTH);
    }

    /**
     * Show the tool bar at the top of the container. Does nothing if it is
     * already installed.
     *
     * @param container container using BorderLayout
     * @param toolBar
     */
    public static void install(Container container, Component toolBar) {
        if (toolBar.getParent() == container || toolBar.getParent() instanceof NorthStackPanel) {
            return;
        }
        Component north = getNorthComponent(container);
        if (north == null) {
            container.add(toolBar, BorderLayout.NORTH);
        } else {
            container.remove(north);
            container.add(new NorthStackPanel(north, toolBar), BorderLayout.NORTH);
        }
        container.revalidate();
        container.repaint();
    }

    /**
     * Remove the tool bar and restore the original component.
     *
     * @param container container passed to install
     * @param toolBar
     */
    public static void uninstall(Container container, Component toolBar) {
        if (toolBar.getParent() instanceof NorthStackPanel stack) {
            stack.remove(toolBar);
            if (stack.getParent() == container) {
                container.remove(stack);
                container.add(stack.header, BorderLayout.NORTH);
            }
        } else {
            container.remove(toolBar);
        }
        container.revalidate();
        container.repaint();
    }

    private static Component getNorthComponent(Container container) {
        if (container.getLayout() instanceof BorderLayout layout) {
            return layout.getLayoutComponent(BorderLayout.NORTH);
        }
        return null;
    }

}
