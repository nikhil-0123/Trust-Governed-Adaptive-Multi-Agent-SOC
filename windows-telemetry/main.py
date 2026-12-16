import sys
import time
import signal
from core.runtime import TelemetryRuntime
from pipeline import WindowsDetectionPipeline
from config.settings import config

def main():
    runtime = TelemetryRuntime()
    pipeline = None
    stop_requested = False
    try:
        runtime.start()
        pipeline = WindowsDetectionPipeline(runtime.logger)
        pipeline.initialize()

        def handle_signal(sig, frame):
            nonlocal stop_requested
            if stop_requested:
                raise KeyboardInterrupt()
            stop_requested = True
            runtime.logger.info("Signal received. Requesting cooperative Windows telemetry shutdown...")
            if pipeline:
                pipeline.request_shutdown()

        try:
            signal.signal(signal.SIGINT, handle_signal)
            signal.signal(signal.SIGTERM, handle_signal)
        except (ValueError, AttributeError):
            pass

        runtime.logger.info(f"Windows Telemetry agent running. Polling interval: {config.windows_event_poll_interval}s.")

        if "--once" in sys.argv:
            pipeline.process_batch()
            sys.exit(0)

        while not stop_requested:
            pipeline.process_batch()
            if stop_requested:
                break
            time.sleep(config.windows_event_poll_interval)

    except KeyboardInterrupt:
        runtime.logger.info("Keyboard interrupt received.")
    except SystemExit as e:
        sys.exit(e.code)
    except RuntimeError as e:
        runtime.logger.error(f"Startup failed: {e}")
        sys.exit(1)
    except Exception as e:
        runtime.logger.exception(f"Fatal error during execution: {e}")
        sys.exit(1)
    finally:
        if pipeline:
            try:
                pipeline.shutdown()
            except Exception:
                pass
        try:
            runtime.stop()
        except Exception:
            pass

if __name__ == "__main__":
    main()
