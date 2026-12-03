<?php
declare(strict_types=1);

namespace IrcMonitor\Irc;

/** Names and explanations of IRC error numerics (RFC 1459/2812 and common extensions). */
final class Numerics
{
    private const ERRORS = [
        '400' => ['ERR_UNKNOWNERROR', 'unknown error'],
        '401' => ['ERR_NOSUCHNICK', 'no such nick or channel'],
        '402' => ['ERR_NOSUCHSERVER', 'no such server'],
        '403' => ['ERR_NOSUCHCHANNEL', 'no such channel'],
        '404' => ['ERR_CANNOTSENDTOCHAN', 'cannot send to channel'],
        '405' => ['ERR_TOOMANYCHANNELS', 'too many channels joined'],
        '406' => ['ERR_WASNOSUCHNICK', 'there was no such nick'],
        '407' => ['ERR_TOOMANYTARGETS', 'too many targets'],
        '408' => ['ERR_NOSUCHSERVICE', 'no such service'],
        '409' => ['ERR_NOORIGIN', 'no origin specified'],
        '411' => ['ERR_NORECIPIENT', 'no recipient given'],
        '412' => ['ERR_NOTEXTTOSEND', 'no text to send'],
        '413' => ['ERR_NOTOPLEVEL', 'no top level domain specified'],
        '414' => ['ERR_WILDTOPLEVEL', 'wildcard in top level domain'],
        '415' => ['ERR_BADMASK', 'bad server/host mask'],
        '421' => ['ERR_UNKNOWNCOMMAND', 'unknown command'],
        '422' => ['ERR_NOMOTD', 'MOTD file is missing'],
        '423' => ['ERR_NOADMININFO', 'no administrative info available'],
        '424' => ['ERR_FILEERROR', 'file error'],
        '431' => ['ERR_NONICKNAMEGIVEN', 'no nickname given'],
        '432' => ['ERR_ERRONEUSNICKNAME', 'erroneous nickname (invalid characters)'],
        '433' => ['ERR_NICKNAMEINUSE', 'nickname is already in use'],
        '436' => ['ERR_NICKCOLLISION', 'nickname collision'],
        '437' => ['ERR_UNAVAILRESOURCE', 'nick or channel temporarily unavailable'],
        '441' => ['ERR_USERNOTINCHANNEL', 'user is not in the channel'],
        '442' => ['ERR_NOTONCHANNEL', 'you are not on that channel'],
        '443' => ['ERR_USERONCHANNEL', 'user is already on the channel'],
        '444' => ['ERR_NOLOGIN', 'user not logged in'],
        '445' => ['ERR_SUMMONDISABLED', 'SUMMON is disabled'],
        '446' => ['ERR_USERSDISABLED', 'USERS is disabled'],
        '451' => ['ERR_NOTREGISTERED', 'you have not registered'],
        '461' => ['ERR_NEEDMOREPARAMS', 'not enough parameters'],
        '462' => ['ERR_ALREADYREGISTRED', 'you may not reregister'],
        '463' => ['ERR_NOPERMFORHOST', 'your host is not permitted to connect'],
        '464' => ['ERR_PASSWDMISMATCH', 'password incorrect or required'],
        '465' => ['ERR_YOUREBANNEDCREEP', 'you are banned from this server'],
        '466' => ['ERR_YOUWILLBEBANNED', 'you will be banned from this server'],
        '467' => ['ERR_KEYSET', 'channel key already set'],
        '471' => ['ERR_CHANNELISFULL', 'channel is full (+l)'],
        '472' => ['ERR_UNKNOWNMODE', 'unknown mode character'],
        '473' => ['ERR_INVITEONLYCHAN', 'invite-only channel (+i), an invite is required'],
        '474' => ['ERR_BANNEDFROMCHAN', 'banned from the channel (+b)'],
        '475' => ['ERR_BADCHANNELKEY', 'channel key required or wrong (+k)'],
        '476' => ['ERR_BADCHANMASK', 'bad channel mask'],
        '477' => ['ERR_NEEDREGGEDNICK', 'registered or identified nick required (+r)'],
        '478' => ['ERR_BANLISTFULL', 'channel ban list is full'],
        '479' => ['ERR_BADCHANNAME', 'illegal channel name'],
        '481' => ['ERR_NOPRIVILEGES', 'permission denied, you are not an IRC operator'],
        '482' => ['ERR_CHANOPRIVSNEEDED', 'you are not a channel operator'],
        '483' => ['ERR_CANTKILLSERVER', 'you cannot kill a server'],
        '484' => ['ERR_RESTRICTED', 'your connection is restricted'],
        '485' => ['ERR_UNIQOPPRIVSNEEDED', 'you are not the original channel operator'],
        '489' => ['ERR_SECUREONLYCHAN', 'secure connection (TLS) required (+Z)'],
        '491' => ['ERR_NOOPERHOST', 'no O-lines for your host'],
        '501' => ['ERR_UMODEUNKNOWNFLAG', 'unknown MODE flag'],
        '502' => ['ERR_USERSDONTMATCH', 'cannot change mode for other users'],
        '510' => ['ERR_NOTIMPLEMENTED', 'not implemented'],
        '520' => ['ERR_OPERONLY', 'channel is restricted to IRC operators'],
        '524' => ['ERR_HELPNOTFOUND', 'no help available on that topic'],
        '525' => ['ERR_INVALIDKEY', 'invalid channel key'],
        '531' => ['ERR_CANTSENDTOUSER', 'cannot send to that user'],
        '671' => ['RPL_WHOISSECURE', 'user is using a secure connection'],
        '691' => ['ERR_STARTTLS', 'STARTTLS failed'],
        '696' => ['ERR_INVALIDMODEPARAM', 'invalid mode parameter'],
        '704' => ['RPL_HELPSTART', 'help start'],
        '723' => ['ERR_NOPRIVS', 'insufficient IRC operator privileges'],
        '900' => ['RPL_LOGGEDIN', 'logged in'],
        '902' => ['ERR_NICKLOCKED', 'SASL: nick is locked'],
        '904' => ['ERR_SASLFAIL', 'SASL authentication failed'],
        '905' => ['ERR_SASLTOOLONG', 'SASL message too long'],
        '906' => ['ERR_SASLABORTED', 'SASL authentication aborted'],
        '907' => ['ERR_SASLALREADY', 'already authenticated with SASL'],
        '908' => ['RPL_SASLMECHS', 'SASL mechanisms available'],
    ];

    public static function isError(string $command): bool
    {
        return preg_match('/^[45]\d\d$/', $command) === 1;
    }

    /** "473 ERR_INVITEONLYCHAN: invite-only channel (+i), an invite is required" */
    public static function describe(string $code): string
    {
        [$name, $text] = self::ERRORS[$code] ?? ['ERR_UNKNOWN_' . $code, 'error code not in the built-in list'];

        return $code . ' ' . $name . ': ' . $text;
    }
}
