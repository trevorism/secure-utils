package com.trevorism;

import java.util.ArrayDeque;
import java.util.Queue;
import java.util.concurrent.Executor;

class ManualExecutor implements Executor {

    private final Queue<Runnable> queued = new ArrayDeque<>();
    boolean runsImmediately = true;

    @Override
    public void execute(Runnable task) {
        if (runsImmediately) {
            task.run();
        } else {
            queued.add(task);
        }
    }

    int queuedCount() {
        return queued.size();
    }

    void runQueued() {
        while (!queued.isEmpty()) {
            queued.poll().run();
        }
    }
}
