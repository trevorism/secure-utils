package com.trevorism;

import java.util.ArrayDeque;
import java.util.Queue;
import java.util.concurrent.Executor;

class ManualExecutor implements Executor {

    private final Queue<Runnable> queued = new ArrayDeque<>();

    @Override
    public void execute(Runnable task) {
        queued.add(task);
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
