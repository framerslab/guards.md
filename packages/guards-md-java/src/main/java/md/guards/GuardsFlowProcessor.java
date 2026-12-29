package md.guards;

import java.util.Objects;
import java.util.concurrent.Flow;

/**
 * Reactive {@link java.util.concurrent.Flow.Processor} adapter that redacts streamed
 * {@link String} chunks through a bounded {@link StreamRedactor} and flushes buffered
 * trailing text upon {@link #onComplete()}.
 */
public final class GuardsFlowProcessor implements Flow.Processor<String, String> {

    private final StreamRedactor redactor;
    private final Object lock = new Object();
    private final Object signalLock = new Object();

    private Flow.Subscription upstream;
    private Flow.Subscriber<? super String> downstream;
    private long downstreamDemand;
    private boolean upstreamCompleted;
    private boolean terminated;
    private boolean downstreamDone;
    private String pendingFlushTail;
    private Throwable deferredError;
    private boolean upstreamSubscribed;

    /**
     * Creates a reactive processor backed by a default {@link StreamRedactor}.
     */
    public GuardsFlowProcessor() {
        this(new StreamRedactor());
    }

    /**
     * Creates a reactive processor configured from a parsed {@link GuardsPolicy}.
     *
     * @param policy Policy controlling redaction categories, style, and streaming bounds
     */
    public GuardsFlowProcessor(GuardsPolicy policy) {
        this(new StreamRedactor(Objects.requireNonNull(policy, "policy")));
    }

    /**
     * Creates a reactive processor wrapping the supplied {@link StreamRedactor}.
     *
     * @param redactor Underlying streaming redactor instance
     */
    public GuardsFlowProcessor(StreamRedactor redactor) {
        this.redactor = Objects.requireNonNull(redactor, "redactor");
    }

    @Override
    public void subscribe(Flow.Subscriber<? super String> subscriber) {
        Objects.requireNonNull(subscriber, "subscriber");
        boolean alreadySubscribed = false;
        boolean fireSubscriptionNow = false;
        synchronized (lock) {
            if (this.downstream != null) {
                alreadySubscribed = true;
            } else {
                this.downstream = subscriber;
                fireSubscriptionNow = this.upstreamSubscribed;
            }
        }
        if (alreadySubscribed) {
            subscriber.onSubscribe(
                    new Flow.Subscription() {
                        @Override
                        public void request(long n) {}

                        @Override
                        public void cancel() {}
                    });
            subscriber.onError(
                    new IllegalStateException(
                            "GuardsFlowProcessor supports a single downstream subscriber"));
            return;
        }
        if (fireSubscriptionNow) {
            deliverDownstreamSubscription(subscriber);
        }
    }

    @Override
    public void onSubscribe(Flow.Subscription subscription) {
        Objects.requireNonNull(subscription, "subscription");
        Flow.Subscriber<? super String> subToInit = null;
        boolean cancelDuplicate = false;
        synchronized (lock) {
            if (this.upstream != null || this.terminated) {
                cancelDuplicate = true;
            } else {
                this.upstream = subscription;
                this.upstreamSubscribed = true;
                subToInit = this.downstream;
            }
        }
        if (cancelDuplicate) {
            subscription.cancel();
            return;
        }
        if (subToInit != null) {
            deliverDownstreamSubscription(subToInit);
        }
    }

    @Override
    public void onNext(String item) {
        Objects.requireNonNull(item, "item");
        Flow.Subscriber<? super String> target = null;
        String emitted = null;
        boolean pullAnother = false;
        Flow.Subscription up = null;
        Throwable errToReport = null;

        synchronized (lock) {
            if (terminated || upstreamCompleted) {
                return;
            }
            try {
                String out = redactor.push(item);
                if (!out.isEmpty()) {
                    emitted = out;
                    target = downstream;
                    if (downstreamDemand != Long.MAX_VALUE && downstreamDemand > 0) {
                        downstreamDemand--;
                    }
                } else if (downstreamDemand > 0 && upstream != null) {
                    pullAnother = true;
                    up = upstream;
                }
            } catch (Throwable t) {
                terminated = true;
                target = downstream;
                errToReport = t;
                up = upstream;
            }
        }

        if (errToReport != null) {
            if (up != null) {
                up.cancel();
            }
            deliverError(target, errToReport);
            return;
        }

        if (emitted != null && target != null) {
            deliverNext(target, emitted);
        } else if (pullAnother && up != null) {
            up.request(1);
        }
    }

    @Override
    public void onError(Throwable throwable) {
        Objects.requireNonNull(throwable, "throwable");
        Flow.Subscriber<? super String> target = null;
        synchronized (lock) {
            if (terminated) {
                return;
            }
            terminated = true;
            if (downstream != null) {
                target = downstream;
            } else {
                deferredError = throwable;
            }
        }
        deliverError(target, throwable);
    }

    @Override
    public void onComplete() {
        Flow.Subscriber<? super String> target = null;
        String immediateTail = null;
        boolean completeNow = false;
        Throwable errToReport = null;

        synchronized (lock) {
            if (terminated || upstreamCompleted) {
                return;
            }
            upstreamCompleted = true;
            try {
                String tail = redactor.flush();
                if (tail.isEmpty()) {
                    terminated = true;
                    target = downstream;
                    completeNow = target != null;
                } else if (downstream != null && downstreamDemand > 0) {
                    if (downstreamDemand != Long.MAX_VALUE) {
                        downstreamDemand--;
                    }
                    immediateTail = tail;
                    terminated = true;
                    target = downstream;
                    completeNow = true;
                } else {
                    pendingFlushTail = tail;
                }
            } catch (Throwable t) {
                terminated = true;
                target = downstream;
                errToReport = t;
            }
        }

        if (errToReport != null) {
            deliverError(target, errToReport);
            return;
        }
        if (immediateTail != null && target != null) {
            deliverNextAndComplete(target, immediateTail);
        } else if (completeNow && target != null) {
            deliverComplete(target);
        }
    }

    private void deliverDownstreamSubscription(Flow.Subscriber<? super String> subscriber) {
        Flow.Subscription downstreamSub =
                new Flow.Subscription() {
                    @Override
                    public void request(long n) {
                        if (n <= 0) {
                            Flow.Subscription up;
                            synchronized (lock) {
                                if (terminated) {
                                    return;
                                }
                                terminated = true;
                                pendingFlushTail = null;
                                up = upstream;
                            }
                            if (up != null) {
                                up.cancel();
                            }
                            deliverError(
                                    subscriber,
                                    new IllegalArgumentException(
                                            "Flow.Subscription.request requires n > 0, got " + n));
                            return;
                        }

                        String flushToSend = null;
                        boolean sendComplete = false;
                        Flow.Subscription upToRequest = null;

                        synchronized (lock) {
                            if (terminated) {
                                return;
                            }
                            if (Long.MAX_VALUE - downstreamDemand <= n) {
                                downstreamDemand = Long.MAX_VALUE;
                            } else {
                                downstreamDemand += n;
                            }

                            if (pendingFlushTail != null) {
                                flushToSend = pendingFlushTail;
                                pendingFlushTail = null;
                                if (downstreamDemand != Long.MAX_VALUE) {
                                    downstreamDemand--;
                                }
                                terminated = true;
                                sendComplete = true;
                            } else if (upstreamCompleted) {
                                terminated = true;
                                sendComplete = true;
                            } else {
                                upToRequest = upstream;
                            }
                        }

                        if (flushToSend != null) {
                            deliverNextAndComplete(subscriber, flushToSend);
                        } else if (sendComplete) {
                            deliverComplete(subscriber);
                        } else if (upToRequest != null) {
                            upToRequest.request(n);
                        }
                    }

                    @Override
                    public void cancel() {
                        synchronized (signalLock) {
                            downstreamDone = true;
                        }
                        Flow.Subscription up;
                        synchronized (lock) {
                            if (terminated) {
                                return;
                            }
                            terminated = true;
                            pendingFlushTail = null;
                            up = upstream;
                        }
                        if (up != null) {
                            up.cancel();
                        }
                    }
                };

        synchronized (signalLock) {
            subscriber.onSubscribe(downstreamSub);
        }

        Throwable err = null;
        boolean sendImmediateComplete = false;
        synchronized (lock) {
            if (deferredError != null) {
                err = deferredError;
                deferredError = null;
            } else if (upstreamCompleted && pendingFlushTail == null && terminated) {
                sendImmediateComplete = true;
            }
        }
        if (err != null) {
            deliverError(subscriber, err);
        } else if (sendImmediateComplete) {
            deliverComplete(subscriber);
        }
    }

    private void deliverNext(Flow.Subscriber<? super String> sub, String item) {
        if (sub == null) {
            return;
        }
        synchronized (signalLock) {
            if (downstreamDone) {
                return;
            }
            sub.onNext(item);
        }
    }

    private void deliverNextAndComplete(Flow.Subscriber<? super String> sub, String item) {
        if (sub == null) {
            return;
        }
        synchronized (signalLock) {
            if (downstreamDone) {
                return;
            }
            sub.onNext(item);
            if (!downstreamDone) {
                downstreamDone = true;
                sub.onComplete();
            }
        }
    }

    private void deliverComplete(Flow.Subscriber<? super String> sub) {
        if (sub == null) {
            return;
        }
        synchronized (signalLock) {
            if (downstreamDone) {
                return;
            }
            downstreamDone = true;
            sub.onComplete();
        }
    }

    private void deliverError(Flow.Subscriber<? super String> sub, Throwable err) {
        if (sub == null) {
            return;
        }
        synchronized (signalLock) {
            if (downstreamDone) {
                return;
            }
            downstreamDone = true;
            sub.onError(err);
        }
    }
}
