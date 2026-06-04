#include "tcpserver.hpp"

TCPServer::TCPServer(boost::asio::io_context &io_context,
                     const std::shared_ptr<Config> &config,
                     const std::shared_ptr<Log> &log)
    : config_(config),
      log_(log),
      io_context_(io_context),
      acceptor_(io_context,
                boost::asio::ip::tcp::endpoint(
                        boost::asio::ip::make_address(config->listenIp()),
                        config->listenPort())) {
    acceptor_.set_option(boost::asio::socket_base::reuse_address(true));

    startAccept();
}

#include <thread>
#include <boost/asio/steady_timer.hpp>

void TCPServer::startAccept() {
    auto client = TCPClient::create(io_context_, config_, log_);
    auto connection = TCPConnection::create(io_context_, config_, log_, client);

    acceptor_.async_accept(
            connection->socket(),
            [this, connection](const boost::system::error_code &error) {
                handleAccept(connection, error);
            });
}

void TCPServer::handleAccept(TCPConnection::pointer connection,
                             const boost::system::error_code &error) {
    try {
        if (!error) {
            if (config_->runMode() == RunMode::server) {
                if (config_->general().tlsEnable) {
                    if (!connection->initTlsServerContext()) {
                        log_->write("[TCPServer handleAccept] TLS server context init failed",
                                    Log::Level::ERROR);
                        connection->socketShutdown();
                        startAccept();
                        return;
                    }

                    connection->tlsSocket().lowest_layer() =
                            std::move(connection->socket());

                    std::thread([this, connection]() {
                        try {
                            if (!connection->doHandshakeServer()) {
                                log_->write("[TCPServer handleAccept] TLS server handshake failed",
                                            Log::Level::ERROR);
                                connection->socketShutdown();
                                return;
                            }
                            connection->startServer();
                        } catch (const std::exception &ex) {
                            log_->write("[TCPServer handleAccept] Exception in handshake thread: " + std::string(ex.what()),
                                        Log::Level::ERROR);
                            connection->socketShutdown();
                        }
                    }).detach();
                    
                    startAccept();
                    return;
                }

                connection->startServer();
            } else {
                connection->startAgent();
            }
        } else {
            log_->write("[TCPServer handleAccept] Error: " + error.message(),
                        Log::Level::ERROR);
            
            auto timer = std::make_shared<boost::asio::steady_timer>(io_context_, std::chrono::milliseconds(100));
            timer->async_wait([this, timer](const boost::system::error_code&) {
                startAccept();
            });
            return;
        }
    } catch (const std::exception &ex) {
        log_->write("[TCPServer handleAccept] Exception: " + std::string(ex.what()),
                    Log::Level::ERROR);
    } catch (...) {
        log_->write("[TCPServer handleAccept] Unknown exception",
                    Log::Level::ERROR);
    }

    startAccept();
}