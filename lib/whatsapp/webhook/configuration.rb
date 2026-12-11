# Copyright (C) 2012-2026 Zammad Foundation, https://zammad-foundation.org/

module Whatsapp::Webhook
  class Configuration
    include Whatsapp::Webhook::Concerns::HasChannel

    def initialize(options:)
      @options = options
    end

    def verify!
      raise VerificationError if @options.blank?

      raise VerificationError if @options[:'hub.mode'] != 'subscribe'
      raise VerificationError if @options[:'hub.challenge'].to_i.zero?

      channel = find_channel!(@options[:callback_url_uuid])
      raise VerificationError if !valid_verify_token?(channel.options[:verify_token])

      @options[:'hub.challenge']
    end

    private

    def valid_verify_token?(expected)
      return false if expected.blank?

      ActiveSupport::SecurityUtils.secure_compare(expected, @options[:'hub.verify_token'].to_s)
    end

    class VerificationError < StandardError
      def initialize
        super(__('The WhatsApp channel webhook configuration could not be verified.'))
      end
    end
  end
end
